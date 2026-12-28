"""demand, --rebuild, --model, --all_sources, --default_source handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import json
from .. import config
from ..cli_config import build_parser
from ..corpus import build_benchmark
from ..origin import origin_map
from ..suite import run_suite, write_model_report
from pathlib import Path

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..__main__ import Ctx


def demand(ctx: Ctx) -> int:
    from ..demand import run as demand_run
    print(demand_run(ctx.registry.lookup, ctx.registry.sources,
                     as_json=ctx.cfg.json))
    return 0


def rebuild(ctx: Ctx) -> int:
    from ..__main__ import CORPUS_PATH
    bench = build_benchmark(ctx.registry.sources, config.CORPUS_PER_TYPE_N)
    bench.save(CORPUS_PATH)
    print(f"rebuilt corpus -> {CORPUS_PATH}")
    return 0


def model(ctx: Ctx) -> int:
    from ..__main__ import _ASSETS_ROOT_DEFAULT, _load_corpus
    from ipdb._merge import SOURCE_RELIABILITY
    corpus = _load_corpus()
    # W0 层1:自采样偏差治理 —— 语料成员在源 raw 文件内的佐证剔除
    origin = origin_map(ctx.registry.sources, corpus.all_ips())
    # 矩阵断言段接线(ADR 0003 Task 3):--assets-dir 缺省同
    # --matrix-scan/run_readout 四层资产根(跨 env 共享事实);
    # 断言分级 = violation 失败级 check / pending 警示行(套件
    # report_checks 段),不重跑语料只跑矩阵扫描段。
    result = run_suite(ctx.registry.lookup, corpus,
                       declared_r=dict(SOURCE_RELIABILITY), origin=origin,
                       sources=ctx.registry.sources,
                       matrix_assets=(Path(ctx.cfg.assets_dir) if ctx.cfg.assets_dir
                                      else _ASSETS_ROOT_DEFAULT))
    md, js = write_model_report(result, ctx.report_dir)
    if ctx.cfg.json:
        print(Path(js).read_text())
    else:
        print(f"model suite: "
              f"{sum(1 for c in result['checks'].values() if c['pass'])}"
              f"/{len(result['checks'])} checks pass\n  report: {md}")
    return 0


def all_sources(ctx: Ctx) -> int:
    from ..__main__ import _JSON_HINT, _eval_source_faces, _print_sampling_skip
    # 源清单含禁用行(验收 §6-5;真注册表 sources 已剥离,禁用行从
    # 禁用面补;替身形状禁用源内联 .sources,faces 归一)
    _evaluable, _excluded_srcs, _private_srcs = _eval_source_faces(ctx.registry)
    if ctx.cfg.json:
        results = []
        for s in _evaluable:
            try:
                _, js, _ = ctx.run_for_source(s.name, registry=ctx.registry,
                                          run_seed=ctx.cfg.run_seed)   # #1422:透传,原被静默忽略
                results.append(json.loads(Path(js).read_text()))
            except Exception as e:
                results.append({"source": s.name, "error": {
                    "code": "internal", "message": str(e), "hint": _JSON_HINT}})
        for s in _excluded_srcs:
            # 评估禁用源:不评估,只出禁用行(无 θ/消融/verdict 记录)
            results.append({"source": s.name, "eval_excluded": True})
        for s in _private_srcs:
            # 私源跳过行(#1835):不评估,只出标记行
            results.append({"source": s.name, "private": True})
        print(json.dumps(results, ensure_ascii=False))
        return 0
    for s in _evaluable:
        _, js, v = ctx.run_for_source(s.name, registry=ctx.registry,
                                  run_seed=ctx.cfg.run_seed)   # #1422:透传,原被静默忽略
        print(f"{s.name:<20} {v.state}")
        _print_sampling_skip(js, source_name=s.name)   # #747:有跳过才占一行
    for s in _excluded_srcs:
        print(f"{s.name:<20} eval-excluded(评估面恒禁用)")
    for s in _private_srcs:
        print(f"{s.name:<20} private(私源/数据目录源,评估基准跳过)")
    return 0


def default_source(ctx: Ctx) -> int:
    from ..__main__ import _JSON_HINT, _json_error, _print_sampling_skip
    if not ctx.cfg.source:
        if ctx.cfg.json:
            _json_error("bad_request", "source required (or pass --all / --rebuild)",
                        "用法:python -m ipdb._eval <source> [--all|--rebuild] --json")
        build_parser().error("source required (or pass --all / --rebuild)")
    if ctx.cfg.json:
        if next((s for s in ctx.registry.sources if s.name == ctx.cfg.source), None) is None:
            _json_error("source_not_found", f"no source named {ctx.cfg.source!r}",
                        "GET /api/sources 或查 backend/ipdb/_sources/ 确认源名")
        try:
            # #757 修批:--run-seed 此前只在 gate/sentinel 路生效,单源入口
            # 静默丢弃(每次 randbits(64))—— 同数据重跑对拍没动线。补上
            # 透传;不传旗标时行为不变(仍 randbits),--all 腿见 #1422。
            md, js, v = ctx.run_for_source(ctx.cfg.source, registry=ctx.registry,
                                       run_seed=ctx.cfg.run_seed)
        except Exception as e:
            _json_error("internal", str(e), _JSON_HINT)
        # 复用 write_report 的 render_json 序列化(顶层已含 source/generated_at)
        print(json.dumps(json.loads(Path(js).read_text()), ensure_ascii=False))
        return 0
    md, js, v = ctx.run_for_source(ctx.cfg.source, registry=ctx.registry,
                               run_seed=ctx.cfg.run_seed)   # #757 修批:透传,原被静默丢弃
    print(f"{ctx.cfg.source}: {v.state}\n  report: {md}")
    _print_sampling_skip(js)                  # #747:有跳过才占一行
    return 0
