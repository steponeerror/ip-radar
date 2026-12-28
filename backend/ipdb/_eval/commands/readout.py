"""readout handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

from typing import TYPE_CHECKING

from ..assets import fingerprint
from ..cli_config import eval_env

if TYPE_CHECKING:
    from ..__main__ import Ctx


def readout(ctx: Ctx) -> int:
    # --keysets-dir 透传(#1674 PR-C,design §3 步 5): 旧面补跑把
    # 键集指到对照期独立目录,长记忆列表按目录推,新旧面快照不混
    # 同一目录(混了 = 两种口径叠在一起);不传 = 缺省共享根,行为逐字不变。
    md_path, items, res = ctx.run_readout(ctx.registry, ctx.report_dir,
                                      assets_dir=ctx.cfg.assets_dir,
                                      keysets_dir=(Path(ctx.cfg.keysets_dir)
                                                   if ctx.cfg.keysets_dir
                                                   else None),
                                      not_before=ctx.cfg.not_before)
    print(f"readout: {len(items)} action items, "
          f"degraded={'yes' if res['degraded'] else 'no'}")
    print(f"  report: {md_path}")
    return 0


def _load_prev_action_block(out_dir: Path) -> tuple[list, dict]:
    """上轮 action-block.json → (ActionItem 列表, header dict); 缺文件 →
    ([], {}); 坏 JSON 直接炸 —— 静默清零会丢整月携带项, 必须响。"""
    from ..monthly import ActionItem
    p = Path(out_dir) / "action-block.json"
    if not p.is_file():
        return [], {}
    data = json.loads(p.read_text())
    items = [ActionItem(**d) for d in data.get("items", [])]
    return items, data.get("header") or {}


def _cloud_v4_ranges(src) -> list[str]:
    """cloud_ranges 源中间文件 → v4 CIDR 清单(§2.1 非指控基础设施层输入)。

    键集正则(_source_ips)剥 CIDR mask 且只吃单文件, 而 cloud_ranges 的
    _path 是目录 → 走源模块 _FEEDS 的 parse 函数直读中间文件(与引擎
    harvest 同码, 单一真实路径); v6 段接线侧即滤(":" 判族), 构建器侧
    另有 version!=4 跳过保险(skipped_v6_blocks 记账)。缺源/缺文件 →
    空(宁少算: 无云段采样, 不炸报告)。"""
    from ipdb._sources import cloud_ranges as _cr
    if src is None:
        return []
    out: list[str] = []
    for _provider, _fetch, parse, filename, _rel, _stale in _cr._FEEDS:
        p = Path(getattr(src, "_path", "")) / filename
        if p.is_file():
            out += [c for c in parse(p.read_bytes()) if ":" not in c]
    return out


def _resolver_ips(srcs: dict) -> list[str]:
    """解析器侧键集 = root_servers ∪ dns_public(§2.1 的 320 侧输入)。

    root_servers.cache 明文 A/AAAA 行 → 键集正则(v4 过滤内置); dns_public.md
    是 sdns:// base64 stamp, 明文 IP 不在文件内(正则恒空)→ 走源模块
    _decode_stamp_ip(harvest 同码纯函数), v6 stamp 弃(宁少算)。"""
    from ipdb._sources.dns_public import _decode_stamp_ip
    from ..keysets import _source_ips
    ips: list[str] = []
    rs = srcs.get("root_servers")
    if rs is not None:
        ips += _source_ips(rs)
    dp = srcs.get("dns_public")
    if dp is not None and Path(getattr(dp, "_path", "")).is_file():
        for ln in Path(dp._path).read_text(errors="ignore").splitlines():
            if not ln.startswith("sdns://"):
                continue
            ip = _decode_stamp_ip(ln[len("sdns://"):].strip())
            if ip and ":" not in ip:
                ips.append(ip)
    return sorted(set(ips))


def _vpn_prefixes(src) -> list[str]:
    """x4bnet_vpn 原样 v4 CIDR/裸 IP 行(保留 mask): 键集正则剥 mask 会把
    VPN 段缩成网络地址单点、过滤失真; 逐行原读(IpListSource.parse_raw
    同款跳注释/空行, ":" 弃 v6)。缺源/缺文件 → 空表 = 无段可剔。"""
    if src is None:
        return []
    p = Path(getattr(src, "_path", ""))
    if not p.is_file():
        return []
    return [ln.strip() for ln in p.read_text(errors="ignore").splitlines()
            if ln.strip() and not ln.strip().startswith("#") and ":" not in ln]


def _oc_latest(out_dir: Path) -> dict[str, float]:
    """S28 冗余度% 数据源: <out_dir>/<source>-<ts>.json(--all 先于
    --readout 落同目录, report.py 秒级 ts 命名)按文件名 ts 取每源最新
    → {源名: metrics.oc.value}。非该形状文件(action-block/mirror-
    manifest/temporal-*)逐个跳过(无该路径即无话); 坏 JSON 跳过不炸
    (_rc_history 同款宽容)。"""
    out: dict[str, tuple[str, float]] = {}
    for p in sorted(Path(out_dir).glob("*-*.json")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if not isinstance(d, dict):
            continue
        m = d.get("metrics")
        oc = m.get("oc") if isinstance(m, dict) else None
        v = oc.get("value") if isinstance(oc, dict) else None
        name = d.get("source")
        if not isinstance(name, str) or not isinstance(v, (int, float)):
            continue
        if name not in out or p.name > out[name][0]:
            out[name] = (p.name, float(v))
    return {k: v for k, (_, v) in out.items()}


def run_readout(registry, out_dir, *, assets_dir=None, keysets_dir=None,
                run_seed=None, run_id=None, not_before=None):
    """§4.2/S26 月轮读数接线: 组合既有纯件, 不实现新读数。

    链: 生产输入(镜像内源文件) → 三件套资产(S36 run_seed) → 键集快照+
    长记忆(T5) → 四层装配(缺 truth = NO-LAYER 哨兵, 报告照发) → 逐层
    读数(F10 快照, asof 锚 = 真值层 created_at, 缺真值层 → None 走普通
    查询, 不虚构锚) → ε 敏感性(真值层 OK 才算, 否则 None → 哨兵行) →
    行动区块 + 月报 + action-block.json(header 快照供下轮 prev 对比)。
    assets/keysets 跨 env 共享(语料/键集是事实不是报告, spec §4.2)。"""
    from ..__main__ import (_ASSETS_ROOT_DEFAULT, _REPO_ROOT,
                            _catalog_excluded, _eval_source_faces)
    from dataclasses import asdict
    from datetime import date, datetime, timezone
    from ..assets import load_asset
    from ..disclosures import render_disclosures
    from ..keysets import _source_ips, export_source_keysets, long_memory_ips
    from ..layer_builders import PER_SOURCE_N, build_all_monthly, non_vpn_resolvers
    from ..layered import assemble_four_layers, epsilon_sensitivity, layered_readout
    from ..monthly import (compose_action_block, compose_monthly_md,
                          load_anchor_green, load_discover_exclusivity,
                          load_discover_proposals, load_dispositions,
                          load_leg_status, load_prev_northstar,
                          northstar_record, render_anchor_oc,
                          render_retire_lines,
                          load_truth_v2_readout, load_positive_recall,
                          load_same_start_audit, load_anchor_conflict,
                          load_face_compare, render_face_note,
                          report_month,
                          render_consensus_diag, render_leg_status,
                          render_northstar, render_scorecard,
                          render_steal_parking_diag,
                          render_anchor_conflict,
                          _KEYED_ARTIFACT_RE,
                          load_keyed_evidence, render_keyed_evidence,
                          render_keyed_footnotes, render_keyed_r_compare,
                          render_same_start_section)
    from ..._ops_store import ops_root  # #210 T4:发现轨北星读面 ops 树根(单源)

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    run_seed = secrets.randbits(64) if run_seed is None else run_seed
    run_id = run_id or datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")

    # 恒禁用源双拆(spec 2026-11-02 §3):读原始文件的面(键集/consensus
    # 层/记分卡)全走可评估面;替身形状把禁用源内联在 .sources 也能归一。
    evaluable, excluded_srcs, private_srcs = _eval_source_faces(registry)
    srcs = {s.name: s for s in evaluable}
    threat_srcs = [s for s in evaluable
                   if getattr(s, "category", None) == "threat"]
    assets_root = (Path(assets_dir) if assets_dir else _ASSETS_ROOT_DEFAULT)
    # #1674 T6 PR-B(design §2②): 键集消费侧在 _source_ips 一层接缺件,
    # 月轮记 0 键、错名留痕(不炸轮、不补数);catalog_excluded 改口径
    # 为「键集取不到的源数」(design §6 问题 5:解析器面下目录源已能
    # 枚举,「_path 是目录」恒真计数失效)。
    ks_errors: dict[str, str] = {}
    source_keysets: dict[str, list[str]] = {}
    for s in threat_srcs:
        errs: list[str] = []
        source_keysets[s.name] = _source_ips(s, errors=errs)
        if errs:
            ks_errors[s.name] = errs[0]
    metas = build_all_monthly(
        assets_root, version=run_id, run_seed=run_seed,
        cloud_ranges=_cloud_v4_ranges(srcs.get("cloud_ranges")),
        resolver_ips=non_vpn_resolvers(
            _resolver_ips(srcs), _vpn_prefixes(srcs.get("x4bnet_vpn"))),
        source_keysets=source_keysets)
    # truth 资产 = ops 侧经 truth_layer 三闸产出(§2.1), 在场才入指纹表
    truth_dir = assets_root / "truth"
    if truth_dir.is_dir():
        metas["truth"] = load_asset(truth_dir)[1]

    keysets_root = (Path(keysets_dir) if keysets_dir else
                    _REPO_ROOT / "backend" / "data" / "eval" / "keysets")
    export_source_keysets(
        evaluable, keysets_root, run_id,
        corpus_fingerprint=fingerprint(
            [f"{k}:{m.fingerprint}" for k, m in sorted(metas.items())]))
    long_memory = long_memory_ips(keysets_root)

    layers = assemble_four_layers(assets_root)
    truth = layers["truth"]
    asof = None
    if truth.status == "OK":
        created = datetime.fromisoformat(metas["truth"].created_at)
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        asof = created.timestamp()
    readout = layered_readout(registry.lookup, layers, out_dir=out_dir,
                              run_id=run_id, asof=asof,
                              sources=evaluable,
                              long_memory=long_memory)
    eps = (epsilon_sensitivity(truth.hit_members, n=len(truth.members),
                               seed=run_seed)
           if truth.status == "OK" else None)

    # Q22 诊断层统计: desync(预期指控源不再指控)需逐成员重查引擎, 不便宜
    # → 不算, 渲染侧 N/A(无证据即无话)。
    actual = len(layers["consensus"].members)
    stats = {
        # P1-1: 分母 = sum(min(PER_SOURCE_N, |键集|)) —— 目录形源(键集提取
        # 结构性贡献 0, 如 firehol/blocklist_de)不入分母, 池竭规则只对
        # 回声收窄(键集实缩)发话, 不再月月假警
        "expected_pool": sum(min(PER_SOURCE_N, len(v))
                             for v in source_keysets.values()),
        "actual": actual,
        "pool": actual,
        "contributing_sources": sum(1 for v in source_keysets.values() if v),
        # 口径(#1674 T6 PR-B): 键集取不到的源数(原「_path 为目录」恒真
        # 计数在解析器面下失效);错名清单非空才加键(review-1758 P2-7:
        # 与 meta.json 同口径),随 stats 落报告件(R3 对得上)。
        "catalog_excluded": _catalog_excluded(threat_srcs, ks_errors),
        "desync": None,
    }
    if ks_errors:
        stats["keyset_errors"] = ks_errors
    readout["assembly_stats"] = stats

    prev_items, prev_header = _load_prev_action_block(out_dir)
    dispositions = load_dispositions(out_dir)
    today = date.today()
    # 能力轨北星观测件(#185, STANDARD.md E-5)——只观测不持门: 零阈值
    # 零退出码零 CI 面, 与回归轨(--anchors 失败即退出码 1)双轨分立
    # (ADR 0008 决策 2)。锚读数直读本轮 --anchors 腿工件(单一真源,
    # 月轮真实序先于本腿); 件先于月报落盘 → 报告族以 monthly-*.md 为
    # readout 腿代表即覆盖本件存在性(monthly_eval.sh 报告族不另设腿)。
    ns = northstar_record(
        readout, load_anchor_green(out_dir / "model"),
        load_prev_northstar(out_dir, run_id),
        run_id=run_id, eval_env=eval_env(), today=today,
        # #210 T4 发现轨两腿注入(ADR 0010 决策⑤, 同 E-5 零持门):
        # 分子分母读 ops 树(queue.md PROPOSE 行 / rounds/*-discover*/
        # d3-measure.json;ops_root 单源 = 生产 P2 桥与 node DOCS_ROOT/ops
        # 同址同文件), 落地面 = 本轮真注册表源名集合; 读面只读永不写,
        # 缺件 → None → N/A 哨兵(无话不虚构)。
        proposed=load_discover_proposals(ops_root()),
        landed=set(srcs),
        exclusivity=load_discover_exclusivity(ops_root()))
    (out_dir / f"northstar-{run_id}.json").write_text(
        json.dumps(ns, indent=1, ensure_ascii=False), encoding="utf-8")
    north_star_lines = render_northstar(ns)
    # 腿级状态行(#193 C5): 月轮壳在 readout 腿前写 leg-status-*.json,
    # 此处渲染进月报 —— 腿级红随工件可见(_alerts 只认心跳 mtime, 红态
    # 必须长在工件里); 无件(首轮/手工跑)不出该节, schema-stable
    # 腿级状态件读一次两用(评审 P2-6): 渲染行 + 域名 / 网址 / 文件哈希的证据腿级守卫
    leg_status = load_leg_status(out_dir)
    leg_status_lines = render_leg_status(leg_status) or None
    # 域名 / 网址 / 文件哈希的证据节(#1416 E3): keyed-evidence 腿先于本腿落 model/ 三件
    # (scorecard/ablation/verdict,同 run_id 成套);只读工件同 truth_v2
    # 附录律,缺件 → 哨兵句不静默省略。not_before(月轮传本轮起点
    # START_S)只认本轮新写的成套产物;腿级守卫:域名 / 网址 / 文件哈希的证据腿 rc 非 0 时
    # 连「取最新一组」都不做(旧件不是本轮读数,不冒充,#1416 验收
    # 门 ④ 触发①)。declared_r 从注册表取(has_keys 源的 reliability,
    # 只读不判);n_monthly_rounds = model/ 里匹配 _KEYED_ARTIFACT_RE 的
    # keyed-verdict 件份数(E5 K2 门槛分母,本轮算一份;与读端同一正则,
    # 不把 keyed-verdict-readout-*.json 这类非成套名误计入,评审 P2-6)
    leg_rc = (leg_status or {}).get("legs", {}).get("keyed-evidence")
    keyed_model_dir = out_dir / "model"
    keyed_bundle, keyed_reason = load_keyed_evidence(
        keyed_model_dir, not_before=not_before)
    if not_before is not None and leg_rc:
        keyed_bundle, keyed_reason = None, f"域名 / 网址 / 文件哈希的证据腿 rc 非 0(rc{leg_rc})"
    if keyed_bundle is None:
        keyed_lines = [f"本轮域名 / 网址 / 文件哈希的证据腿没出件({keyed_reason})。"]
        keyed_counts = None
        sc = {}
    else:
        sc = keyed_bundle["scorecard"]
        keyed_lines = (
            render_keyed_evidence(
                sc, keyed_bundle["ablation"], keyed_bundle["verdict"],
                run_id=keyed_bundle["run_id"])
            + [""]
            + render_keyed_r_compare(
                keyed_bundle["verdict"],
                {s.name: getattr(s, "reliability", None)
                 for s in evaluable if getattr(s, "has_keys", False)},
                sum(1 for q in keyed_model_dir.iterdir()
                    if (m := _KEYED_ARTIFACT_RE.match(q.name))
                    and m.group(1) == "verdict")
                if keyed_model_dir.is_dir() else 0)
            + [""]
            + render_keyed_footnotes(sc))
        keyed_counts = {
            s["source"]: (s.get("ip_keys"), s.get("key_index_rows"))
            for s in sc.get("sources") or []}
    # v2 附录节(#261 T2, ADR 0017 §4): 读最新腿工件嵌月报(件先于月报
    # 落盘, northstar 读 anchors 工件同律);主判定分离 —— 本管线只读
    # 附录工件、永不直读 truth-v2 语料件(删语料件月报字节不变, 负例
    # 测试钉住);缺件 → None → 渲染 N/A 哨兵不静默省略。
    from ..truth_v2_readout import render_truth_v2_appendix
    truth_v2_lines = render_truth_v2_appendix(
        load_truth_v2_readout(out_dir / "model"))
    # 召回(阳性锚)节(#350): 读最新腿工件嵌月报(truth_v2 附录同律:
    # 本管线只读工件, 件由 quality-contract recall-positive-anchors 腿
    # 先于本腿落 model/);只测量不持门, 缺件 → None → N/A 哨兵
    from ..positive_recall import render_positive_recall_section
    recall_lines = render_positive_recall_section(
        load_positive_recall(out_dir / "model"))
    # 同起点审计节(#755): 读最新腿工件嵌月报(positive_recall 同律:
    # 本管线只读工件,件由月轮壳 same-start-audit 腿先于本腿落盘——
    # 本腿执行序在 readout 前);只测量不持门(信息性盘点 #575 步 2),
    # 缺件 → None → N/A 哨兵
    same_start_lines = render_same_start_section(
        load_same_start_audit(out_dir / "same-start-audit"))
    # 冲突地址行(#803): 读 ops 健康轮锚巡检件 results[].conflict(#188)
    # 嵌月报(判定门旁只观测不持门); 缺件/降级信封 → 「巡检件缺」哨兵,
    # 不把「没数据」写成 0(哲学 2)。月键 = 报告月 = 运行日的前一个月
    # (评审 P1-1: 月轮 timer 每月 1 日跑,当月尚零个健康轮); 按报告月
    # 全月聚合记账,非末轮快照(评审 P1-2: 冲突是瞬态,快照会把有过
    # 冲突的月报成 0)。
    conflict_month = report_month(today)
    conflict_lines = render_anchor_conflict(
        load_anchor_conflict(ops_root(), conflict_month), conflict_month)
    # 冲突事件节(#1593): 数据只来自 verdict_conflict 读数件(消融腿
    # 落 model/conflict-events-*.ndjson,件先于月报落盘同律);无件 →
    # 「本轮无读数件」哨兵,不把缺证据写成 0(哲学②)。not_before 透传
    # (评审 P1-1): 报告目录跨月累积,只认本轮新件,旧月读数件不冒充
    # 本轮(先例 load_keyed_evidence 同律)。
    from ..conflict_events import (load_conflict_events,
                                  render_conflict_events_section)
    conflict_event_lines = render_conflict_events_section(
        load_conflict_events(Path(out_dir) / "model", not_before=not_before))
    # 采样面口径节(#1674 PR-C): 件由月轮壳 FACE_COMPARE=1 显式对照腿
    # 先于本腿落 eval_dir()/compare/face-compare/(月轮壳执行序已调到
    # 本腿前,评审-1761 P1-1);loader 按 not_before(月轮壳 START_S)
    # 过滤,旧轮件不冒充当轮。旧面补跑 readout 腿壳另设
    # IP_RADAR_FACE_COMPARE_FILE=本轮件路径,loader 按路径精确取(补跑
    # 的 eval_dir 是对照根,不走 glob)。缺省不触发 = 缺件 → 哨兵,不
    # 静默省略。长记忆列表翻面当月的一次性变化口径与对照期结束判据
    # 在此写明(所有者 2026-12-21 裁 design §6 问题 6「接受并在月报
    # 写明」;判据改可触发阈值,评审-1761 P1-3)。
    face_lines = render_face_note(load_face_compare(
        out_dir, not_before=not_before,
        exact_path=os.environ.get("IP_RADAR_FACE_COMPARE_FILE") or None))
    # 待退役清单节(#2185,#2150-b3;只读汇总,不开/关条目不改权重):
    # 三路数据 = 在飞条目(list_items,坏文件显式报错不静默)、探针
    # state.json(_load_state 自带 fail-soft,缺/坏回空)、记分卡冗余度
    # (oc_latest 同款装配)。传 render_retire_lines → compose 的
    # retire_lines,缺省 None 不出节(schema-stable)。
    from ... import _ops_items, _admission_probe
    oc_latest = _oc_latest(out_dir)
    retire_lines = render_retire_lines(
        _ops_items.list_items(), _admission_probe._load_state(),
        oc_latest=oc_latest)
    items = compose_action_block(readout, prev_items, dispositions, today)

    model_dir = out_dir / "model"
    history = []
    if model_dir.is_dir():
        for f in sorted(model_dir.glob("model-*.json")):
            try:  # _rc_history 同款: 坏历史报告跳过不炸
                history.append(json.loads(f.read_text()))
            except ValueError:
                continue
    corpus = {k: {"version": m.version, "fingerprint": m.fingerprint}
              for k, m in metas.items()}
    prev_fp = {k: (v.get("fingerprint") if isinstance(v, dict) else v)
               for k, v in (prev_header.get("corpus") or {}).items()}
    md = compose_monthly_md(
        readout,
        render_disclosures(readout, metas, extra=[
            f"run_seed={run_seed}(S36: 采样 seed 逐字节可复现, 逐资产真值在"
            " meta.params.run_seed —— infra 输入指纹未变时沿用前轮 seed,"
            " 冻结采样防指纹噪声)"]),
        items, render_scorecard(history,
                                evaluable + excluded_srcs + private_srcs,
                                oc_latest=oc_latest,
                                keyed_counts=keyed_counts,
                                skip_private_names=[s.name for s in private_srcs]),
        render_consensus_diag(stats) + render_anchor_oc(keysets_root),
        {"eval_env": eval_env(), "corpus": corpus,
         "prev_fingerprints": prev_fp,
         "annual": dispositions.get("last_annual_review"),
         "today": today, "epsilon": eps},
        steal_parking_lines=render_steal_parking_diag(keysets_root),
        north_star_lines=north_star_lines,
        leg_status_lines=leg_status_lines,
        truth_v2_lines=truth_v2_lines,
        recall_lines=recall_lines,
        same_start_lines=same_start_lines,
        conflict_lines=conflict_lines,
        conflict_event_lines=conflict_event_lines,
        eval_excluded_names=[s.name for s in excluded_srcs],
        skip_private_names=[s.name for s in private_srcs],
        keyed_lines=keyed_lines,
        face_lines=face_lines,
        retire_lines=retire_lines)
    md_path = out_dir / f"monthly-{run_id}.md"
    md_path.write_text(md, encoding="utf-8")
    (out_dir / "action-block.json").write_text(json.dumps(
        {"header": {"run_id": run_id, "run_seed": run_seed,
                   "eval_env": eval_env(), "today": today.isoformat(),
                   "epsilon": eps, "corpus": corpus},
         "items": [asdict(i) for i in items]},
        indent=1, ensure_ascii=False), encoding="utf-8")
    return md_path, items, readout
