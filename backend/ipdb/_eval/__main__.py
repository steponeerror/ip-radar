"""CLI: wires the pure harness to the real ipdb._registry.

  python -m ipdb._eval <source>      # single-source verdict + report
  python -m ipdb._eval --rebuild     # rebuild the frozen benchmark corpus
  python -m ipdb._eval --all         # per-source verdict table (no ranking in v1)
  python -m ipdb._eval --model       # corroboration-contrast model over all sources + acceptance suite
  python -m ipdb._eval --exclusive <feed>   # 候选 feed IP 独占率探针(2026-10-18)
  python -m ipdb._eval --keyed-overlap <feed>  # 候选文件条目重合探针(#1012,只读证据索引)
  python -m ipdb._eval --keyed-scorecard       # 域名 / 网址 / 文件哈希的证据记分卡(#1012,源×类型,只读证据索引)
  python -m ipdb._eval --keyed-ablation        # 去掉某来源后的条目对比(#1401/E2,逐个带证据索引的源关一次)
  python -m ipdb._eval --keyed-verdict-worklist --batch 2026-12  # E4b 待核清单(#1404,只读,零网络)
  python -m ipdb._eval --keyed-verdict-readout  # E4a 人工核对读数(#1404,只读裁决文件)
  python -m ipdb._eval --temporal    # λ_s prequential confirmation rate over model history (W1)
  python -m ipdb._eval --consensus-share  # 源可靠度试算(#544 C,只测量不持门)
  python -m ipdb._eval --sentinel <source>  # 物化生效性哨兵(Q18 §3.2, materialize_source.sh 2/3)
  python -m ipdb._eval --gate <source>      # 接入关(spec §3.1: S7 镜像对齐→双口径报告)
  python -m ipdb._eval --canary      # 季度 canary 冻结判例复跑(S10)
  python -m ipdb._eval mirror-sync --host H --face main|truth-v2|honyport \
      --dst D [--dry-run]   # 拉取面同步单源入口(#489, 月轮三面共用)

  旗标按阶段编号排列,不是代码里的实际分派顺序。
"""
from __future__ import annotations
import argparse
import json
import logging
import os
import random
import secrets
import sys
from pathlib import Path
from dataclasses import dataclass
from typing import Any, Callable, NamedTuple

from . import config
from . import gate_mirror
from .ablation import run_ablation
from .assets import fingerprint
from .benign import BenignChecker
# #726:旗标面与解析容器住 cli_config;build_parser 一并 re-export
#(第①笔快照测试与 main 内两处 p.error 的替代写法都用它)。
# 第③笔起 eval_env/report_dir/registry_data_dir/REPORT_DIR 定义已搬
# cli_config,在此 re-export:14 处包内惰性 import 与 15 处 monkeypatch
# 打的都是 __main__ 的名字,re-export 后 patch 缝与导入期快照时机不变。
from .cli_config import (REPORT_DIR, build_parser, eval_env, load_config,
                         registry_data_dir, report_dir)
from .cli_config import EvalConfig
from .commands import (audit, anchors, consensus_share, exclusive, gate,
                       keyed, matrix_scan, positive_recall, probes,
                       quality_contract, readout, sentinel, temporal,
                       truth_v2, verdict)
# re-export:测试与脚本仍从本模块取 run_readout(#2144 搬家不改名)
from .commands.readout import run_readout
from .corpus import Corpus, sample_source_ips_with_stats, stable_seed
from .independence import oc_suspicion_pairs
from .metrics import (compute_other_distribution, mc, cg, conflict, oc,
                      fp_proxy, other_pct, confidence_uplift, dead_slot_fill,
                      pairs, field_pairs, detail_increment_readout)
from .pairwise import pairwise_oc, source_pair_sets
from .report import write_report
from .verdict import assess


def _warn_gate_report_in_mirror() -> None:
    """#1754 回修评审 P1-1 第二道防线(不改行为,只提醒):gate 报告落点
    report_dir() 若随 IP_RADAR_DATA_DIR 落进 gate 镜像工作副本
    (.eval-gate-mirror 类目录),镜像 sync 的 --delete-after 只豁免候选名,
    跑第二个候选的 gate / 重跑会清掉上一份 gate 报告(gate 报告必附 PR
    的硬门证据 = 证据灭失)。命中时启动打一条 WARNING,提醒显式设
    IP_RADAR_EVAL_DIR 把报告根指回持久目录(主检出 backend/data/eval)。
    SKILL.md 的 gate 命令已补显式 env(第一道防线);此处只对「名字含
    mirror 或路径在 .eval-* 下」的镜像目录形态告警。"""
    from .._paths import data_dir   # call-time 解析,cli_config.registry_data_dir 同律
    rd, data = report_dir(), data_dir()
    try:
        rd.relative_to(data)
    except ValueError:
        return
    if any("mirror" in seg.lower() or seg.startswith(".eval-")
           for seg in data.parts):
        logging.getLogger(__name__).warning(
            "gate 报告目录 %s 落在镜像数据目录 %s 之下:镜像 sync 的 "
            "--delete-after 会清掉非候选文件,重跑 gate 会删掉上一份 gate "
            "报告;请显式设 IP_RADAR_EVAL_DIR 指回持久报告根",
            rd, data)

_PKG_DIR = Path(__file__).resolve().parent              # backend/ipdb/_eval
_REPO_ROOT = _PKG_DIR.parents[2]                        # _eval -> ipdb -> backend -> repo root
# 四层资产根缺省(run_readout / --model / --matrix-scan 三口同值;资产跨
# env 共享是事实不是报告, spec §4.2)—— 终审 M-3: 三处 inline 副本收口
_ASSETS_ROOT_DEFAULT = _REPO_ROOT / "backend" / "data" / "eval" / "assets"
# T9 gate 镜像参数(S7/Q11, spec 2026-10-12-eval-loop-hardening-design.md §3.1):
# prod host 缺省 = gate_mirror.PROD_HOST_DEFAULT(#489 起唯一真源在镜像契约,
# 原 _PROD_HOST_DEFAULT 第二份已删;月轮脚本同值由对拍测试钉)—— 生产卷
# 唯一既存部署事实, 不复制进 config.py 造第二真源;mirror dir 缺省 =
# spec §3.1 本地常驻 .eval-gate-mirror/(.gitignore 已忽略)。env 覆盖照
# _registry.DATA_DIR(IP_RADAR_DATA_DIR)先例 —— call-time 解析(report_dir
# 同款, 测试免 reload)。
_GATE_PROD_HOST_ENV = "IP_RADAR_GATE_PROD_HOST"
_GATE_MIRROR_DIR_ENV = "IP_RADAR_GATE_MIRROR_DIR"
_GATE_MIRROR_DEFAULT = _REPO_ROOT / ".eval-gate-mirror"   # spec §3.1, 已 gitignore


def gate_prod_host() -> str:
    return os.environ.get(_GATE_PROD_HOST_ENV, gate_mirror.PROD_HOST_DEFAULT)


def gate_mirror_dir() -> Path:
    return Path(os.environ.get(_GATE_MIRROR_DIR_ENV,
                               str(_GATE_MIRROR_DEFAULT)))


def mirror_sync_cli(argv: list[str] | None = None, *,
                    runner: Callable[[list[str]], Any] | None = None) -> int:
    """`python -m ipdb._eval mirror-sync` 入口(#489 同步契约单源动作)。

    月轮三拉取面(main/truth-v2/honyport)经此调 gate_mirror.sync_face:
    旗标/源路径/rc 容忍/rc 24 留痕全部出自 SYNC_FACES, 本入口只做参数面
    (回显行/拒绝行/退出码), 返回退出码(0=完成或容忍, 1=拒绝)。rsync
    输出透屏不捕获(月轮要看进度);零环境变量依赖(月轮每轮多三次本
    调用, 导入面不得加新重量)。回显行与月轮改前逐字相同(级联测试钉):
    主面 `==> rsync: <源> -> <目标>/`,另两面带面标签。runner 注入仅供
    测试(不真跑 rsync)。主面另有护栏(返工二-11): 目标解析为根目录或
    非空却不像生产卷镜像 → 拒绝退 2;rsync 起不来(OSError 族, 返工
    二-9)→ 一行拒绝退 1, 不甩栈。
    """
    p = argparse.ArgumentParser(prog="python -m ipdb._eval mirror-sync",
                                description="同步一个生产拉取面(#489)")
    p.add_argument("--host", default=gate_mirror.PROD_HOST_DEFAULT,
                   help="生产机(缺省 = 镜像契约 PROD_HOST_DEFAULT)")
    p.add_argument("--face", required=True,
                   choices=list(gate_mirror.SYNC_FACES),
                   help="拉取面: main=生产卷镜像; truth-v2=周快照; honyport=日 CSV")
    p.add_argument("--dst", required=True, help="本地目标目录(尾斜杠自动加)")
    p.add_argument("--dry-run", action="store_true",
                   help="只回显将执行的命令行, 不跑 rsync 不建目录")
    a = p.parse_args(argv)
    spec = gate_mirror.SYNC_FACES[a.face]
    if a.face == "main" and not a.dry_run:
        # 主面护栏(返工二-11): 主面带 --delete-after, 目标指错会把不相干
        # 目录清成镜像。解析后是根目录, 或已存在且非空却完全不像生产卷
        # 镜像(没有任何名字含 .lmdb. 的条目、也没有 eval-heartbeat)
        # → 拒绝退 2;目标不存在或为空 = 第一次同步, 照常。另外两面不带
        # --delete-after(增量拉取不删件), 不设栏。dry-run 不设栏(不落盘
        # 无风险)。
        dst_path = Path(a.dst)
        reject = dst_path.resolve() == Path("/")
        if not reject and dst_path.is_dir():
            entries = list(dst_path.iterdir())
            reject = bool(entries) and not any(
                ".lmdb." in e.name or e.name == "eval-heartbeat"
                for e in entries)
        if reject:
            print("拒绝: 目标目录不像生产卷镜像", file=sys.stderr)
            return 2
    head = f"==> rsync({spec['label']}): " if spec["label"] else "==> rsync: "
    # 回显行取拼好的命令末两个参数(返工二-8: 打印的=执行的同一份;
    # dry_run=True 只拼 argv 不落盘不执行)。flush=True(P1): stdout 非终端
    # 时是块缓冲, rsync 子进程直写同一 fd, 不 flush 回显会排到 rsync 输出
    # 之后(级联用 RSYNC-STUB-OUTPUT 标记行钉顺序)。
    cmd = gate_mirror.sync_face(a.host, a.face, a.dst,
                                dry_run=True)["command"]
    print(f"{head}{cmd[-2]} -> {cmd[-1]}", flush=True)
    if a.dry_run:
        return 0
    try:
        res = gate_mirror.sync_face(a.host, a.face, a.dst, capture=False,
                                    raise_on_fail=False, runner=runner)
    except OSError as e:
        # rsync 不在/起不来(FileNotFoundError 等 OSError 族): 一行拒绝,
        # 不甩 Python 栈(返工二-9)。rc 为负数(rsync 被信号杀)仍走下方
        # 拒绝路径保持原样。
        print(f"拒绝: {spec['reject']}(rsync 不在或起不来: {e})",
              file=sys.stderr)
        return 1
    if not res["ok"]:
        print(f"拒绝: {spec['reject']} (rc={res['rc']})", file=sys.stderr)
        return 1
    if res["rc"] == 24:
        print(f"-- {gate_mirror.RC24_NOTE}")
    return 0


# 导入期快照:CLI 每次进程启动即等价 report_dir();保留模块属性作为
# main() 的读取点与既有测试 monkeypatch 缝(tests/eval/test_eval_temporal)。
# 定义已搬 cli_config(#726 第③笔),顶部 from .cli_config import 的 REPORT_DIR 就是
# 唯一定义(评审 S-1 删掉了这里重复的一次 report_dir());14 处包内惰性 import 与
# 15 处 monkeypatch(M.REPORT_DIR/M.report_dir)打的都是 __main__ 的名字,re-export 后
# patch 缝与导入期快照时机一概不变。
CORPUS_PATH = _PKG_DIR / "corpus.json"                  # curated in-package asset (spec §5)
NEUTRAL_ASSET = _PKG_DIR / "neutral_ips.json"           # W0 中性层静态资产(T1)


def _load_corpus() -> Corpus:
    """--model/--dsem 入口统一装填:frozen benchmark + 静态中性层
    (W0 层2,资产逐轮恒定,运行期只加载不重采样)。中性层进
    all_ips → 进快照。"""
    corpus = Corpus.load(CORPUS_PATH) if CORPUS_PATH.exists() else Corpus()
    corpus.neutral = json.loads(NEUTRAL_ASSET.read_text())
    return corpus

_JSON_HINT = "确认 DB 已 load / corpus 存在(--rebuild)"
# 只读动作(--keyed-* 家族,前置于 load_db)的提示:说的应是它们真读的
# 东西在位与否,#1426 留话、#1429 评审 P2-4 换上
_READONLY_HINT = "确认裁决文件 / 数据目录里的证据索引在位(只读动作,不建库)"
# no_key_store 专用提示(#1425,#1412 r2 P3 / #1421 r2 P3-4):_JSON_HINT 是给
# IP 评估用的,域名 / 网址 / 文件哈希的证据分支拿不到证据索引时说「DB/corpus」文不对题。
_NO_KEY_STORE_HINT = ("确认带证据索引的源已建成证据索引(带证据索引的源跑过物化,"
                     "生成 *.strkeys.lmdb.ptr)/ 数据目录指向正确")


def _rc_history(source_name: str, model_dir: Path) -> list[int]:
    """W4:REPORT_DIR/model 历史报告里该源 rc 序列(升序,同日期多份取
    字典序最后,惯例同 _eval_reader)。旧报告无 source_health 键 → 无条目
    —— 首轮(本任务之后才有的证据)自然为空,assess 只判 empty。"""
    if not model_dir.exists():
        return []
    by_date: dict[str, tuple[str, dict]] = {}
    for f in sorted(model_dir.glob("model-*.json")):
        try:
            r = json.loads(f.read_text())
        except ValueError:
            continue
        sh = r.get("source_health") if isinstance(r, dict) else None
        if not isinstance(sh, dict):
            continue
        date = str(r.get("generated_at") or "")
        if date not in by_date or f.stem > by_date[date][0]:
            by_date[date] = (f.stem, sh)
    out = []
    for date in sorted(by_date):
        entry = by_date[date][1].get(source_name)
        if isinstance(entry, dict) and isinstance(entry.get("rc"), int):
            out.append(entry["rc"])
    return out


def _json_error(code: str, message: str, hint: str, rc: int = 1) -> None:
    """--json 模式统一错误出口:stdout 合法 JSON + 非零退出(spec §5.2);
    rc 可覆写(T9 gate 镜像失配族 rc=3, 与通用 rc=1 区分)。"""
    print(json.dumps({"error": {"code": code, "message": message, "hint": hint}},
                     ensure_ascii=False))
    sys.exit(rc)


def _real_registry():
    """Bind the real ipdb._registry to the harness's injected interfaces."""
    import ipdb._registry as reg

    def lookup(ip, asof=None):
        # asof(T10 时钟锚)仅月轮读数用; 其它调用方单参不变
        return reg.lookup(ip, asof=asof).to_dict()

    def lookup_key(key, enforce_key_types=False):
        # 只键源哨兵(#1071)的 CLI 分派走本属性:#1069 实测发现评估面
        # namespace 漏暴露 lookup_key,--sentinel <只键源> 在 key_sentinel_probe
        # 调用处 AttributeError(#1071 遗漏——前置票测试直传真 Registry,
        # 没走 CLI;命令行这条路从来就没通过,#1069 顺带修)。Registry.lookup_key 返回的已是 dict,
        # 不转 to_dict;不加额外过滤/参数改写(源开关、eval_excluded 都经
        # reg 自身状态生效,和 IP 那条一样)。缺省 enforce_key_types=False
        # (#1371):按类型开关只拦用户查询(decisions.md D4/D8),评估量的
        # 是数据;key_sentinel_probe 会显式透传同一开关,签名保持一致。
        return reg.lookup_key(key, enforce_key_types=enforce_key_types)

    def toggle(name, enabled):
        # in-memory only — NEVER reg.set_source_enabled (which persists).
        # 必须整表替换而非原地 .add/.discard(set_disabled 同款,#555):
        # registry 身份键控缓存(_enabled_cache/_org_hooks_cache,Task 4)按
        # _disabled 对象身份失效,原地改会让消融 baseline/candidate 恒同、
        # 指标静默全零(终审 Critical-1,2026-10-11)。函数体在
        # keyed_ablation.in_memory_toggle(#1401 P2-1:抽成模块级函数,
        # 键去源对比两边共用同一个实现,不再各抄一份)。
        from .keyed_ablation import in_memory_toggle
        in_memory_toggle(reg, name, enabled)

    def lookup_key_with_input(key, asof=None, enforce_key_types=False):
        # A2 出口(#1401 E2 用):键去源对比要按本轮 asof 锚查、并绕过
        # 按类型开关(#1371,评估量的是数据);返回三元组的第一个载荷。
        return reg.lookup_key_with_input(
            key, asof=asof, enforce_key_types=enforce_key_types)[0]

    from types import SimpleNamespace
    # 恒禁用红线(spec 2026-11-02 §3):eval_excluded 源从评估面源清单剥离。
    # 评估侧读原始文件的面(键集快照/consensus 层/benchmark 采样/origin/
    # demand/model suite)不看 registry 禁用态,单靠 toggle 拦不住 —— 在此
    # 单一choke point 剥离;禁用面对象经 eval_excluded_sources 透出
    # (记分卡行/注脚/拒跑集仍可用,不丢谱系信息)。
    _excluded = [s for s in reg.sources() if getattr(s, "eval_excluded", False)]
    _excluded_names = {s.name for s in _excluded}
    # Q27(#1835,rulings Q4/Q27):数据目录源与私源不进评估基准。私源名集
    # 读注册表现成属性 private_source_names()(env ∪ 数据目录声明,单一
    # 公式 _private_names_with_data_decls 在 _registry 侧已并好,公式不抄
    # 第二份);声明标记 declared_in=="data" 再兜一道防运行期换源后的
    # 名单漂移。被剥源经 eval_skipped_private 透出(记分卡行/注脚/
    # 拒跑集照 eval_excluded 同款消费,谱系不丢)。
    _private_names = set(reg.private_source_names())
    _skipped = [s for s in reg.sources()
                if s.name not in _excluded_names
                and (s.name in _private_names
                     or getattr(s, "declared_in", None) == "data")]
    _skipped_names = {s.name for s in _skipped}
    return SimpleNamespace(
        sources=[s for s in reg.sources()
                 if s.name not in _excluded_names
                 and s.name not in _skipped_names],
        eval_excluded_sources=_excluded,
        eval_skipped_private=_skipped,
        load_db=reg.load_db,
        lookup=lookup,
        lookup_key=lookup_key,
        lookup_key_with_input=lookup_key_with_input,
        toggle=toggle,
    )


def combine_sentinel_results(ip_res: dict, key_res: dict) -> dict:
    """混合带域名 / 网址 / 哈希的源(ip_rows=True 且 has_keys=True,#1057)两腿合成:
    IP 腿结果为底(既有顶层键全保留),原样附查询对象腿结果为
    key_probe;顶层 pass/status 按先败的腿点名 —— IP 腿先跑先败,任一
    腿失败即 pass=False(status=ip:<原状态> / key:<原状态>),两腿都过
    才 pass=True + status=OK。rc 契约不变(出口同一行 pass=False → 1)。"""
    out = dict(ip_res)
    out["key_probe"] = dict(key_res)
    if ip_res["pass"] is False:
        out["pass"] = False
        out["status"] = f"ip:{ip_res['status']}"
    elif key_res["pass"] is False:
        out["pass"] = False
        out["status"] = f"key:{key_res['status']}"
    else:
        out["pass"] = True
        out["status"] = "OK"
    return out


def _eval_source_faces(registry) -> tuple[list, list, list]:
    """评估面源三拆(恒禁用红线 spec 2026-11-02 §3 + Q27 私源跳过
    #1835)→ (可评估面, 禁用面, 私源跳过面)。

    真注册表经 _real_registry 已剥离并携拆面 eval_excluded_sources /
    eval_skipped_private;lookup-only 测试替身可能把禁用源直接放
    .sources(无拆面属性)—— 按类属性兜一道,两种形状归一(三面名字
    互斥:私源跳过只收非 eval_excluded 的源)。记分卡禁用行/导语注脚/
    --all 禁用行吃禁用面;私源跳过行/注脚/拒跑集吃跳过面(#1835)。"""
    srcs = list(getattr(registry, "sources", ()))
    excluded = list(getattr(registry, "eval_excluded_sources", ()))
    ex_names = {s.name for s in excluded}
    for s in srcs:
        if getattr(s, "eval_excluded", False) and s.name not in ex_names:
            excluded.append(s)
            ex_names.add(s.name)
    skipped = [s for s in getattr(registry, "eval_skipped_private", ())
               if s.name not in ex_names]
    skip_names = {s.name for s in skipped} | ex_names
    evaluable = [s for s in srcs if s.name not in skip_names]
    return evaluable, excluded, skipped


def force_eval_excluded(registry) -> set[str]:
    """启动即对 eval_excluded 源强制禁用(in-memory,永不落盘)。

    经 registry.toggle(消融同通道:重赋值 _disabled,registry 身份键控
    缓存即刻失效)——θ/消融/verdict/锚回归/融合读数全模式的 lookup
    都在禁用态下运行(spec 2026-11-02 §3);读原始文件的键集/语料/资产
    面另由 _real_registry 剥离(两道都拦,缺一即漏)。返回禁用名集
    (空 = 无此类源,现有行为零变化)。sources/toggle 宽容缺席:
    lookup-only 测试替身不携源面(真 _real_registry 全模式恒有)。"""
    _, excluded, skipped = _eval_source_faces(registry)
    # 私源跳过面同通道禁用(#1835):剥离只拦读原始文件的面,消融
    # baseline/融合级 lookup 投票仍会含它 → 与 eval_excluded 同一
    # in-memory toggle 拦掉(评估基准不掺私源证据, rulings Q27)。
    for name in sorted(s.name for s in skipped):
        registry.toggle(name, False)
    for name in sorted(s.name for s in excluded):
        registry.toggle(name, False)
    return {s.name for s in excluded}


def run_for_source(source_name: str, registry=None, corpus_path=CORPUS_PATH,
                   out_dir=None, benign=None, run_seed: int | None = None):
    registry = registry or _real_registry()
    benign = benign or BenignChecker()
    # S37:out_dir 缺省按当前 env 解析(月轮 monthly / 本地 dev 各归各目录)
    out_dir = report_dir() if out_dir is None else out_dir
    rng = random.Random(stable_seed(source_name))

    corpus = Corpus.load(corpus_path) if corpus_path.exists() else Corpus()
    # S36:run 级 seed 缺省显式随机(randbits 64)——不回退源名/文件内容
    # 派生的可预测纯函数(那正是本任务要堵的洞),先于 candidate 采样注入
    run_seed = run_seed if run_seed is not None else secrets.randbits(64)
    # dynamic candidate stratum: fresh sample each run.
    src_obj = next((s for s in registry.sources if s.name == source_name), None)
    sampling_stats = None
    if src_obj is not None:
        # #747:采样带跳过统计(二进制文件/非法 token 计数写进该源样本工件)
        corpus.candidate_ips, sampling_stats = sample_source_ips_with_stats(
            src_obj, config.CORPUS_CANDIDATE_N, rng, run_seed=run_seed)

    baseline, candidate_snap = run_ablation(registry.lookup, registry.toggle,
                                            source_name, corpus)
    # 冲突事件读数件(#1593): 消融候选快照里 verdict_conflict 组逐事件
    # 落 model/conflict-events-<source>-<ts>.ndjson(一轮一件;证据
    # 永不灭失——conflict 指标的 detail 此前在写盘面被裁)。写盘失败
    # 不炸轮(警告后返回 None,消融报告照常)
    from .conflict_events import collect_conflict_events, write_conflict_events
    write_conflict_events(collect_conflict_events(candidate_snap),
                          Path(out_dir) / "model", source_name)

    total_pairs = len(pairs(candidate_snap)) or 1
    _mc = mc(baseline, candidate_snap, source_name, total_pairs)
    metrics = {
        "MC": _mc,
        "CG": cg(baseline, candidate_snap, source_name),
        "conflict": conflict(baseline, candidate_snap),
        "oc": oc(baseline, candidate_snap, source_name),
        "dead_slot_fill": dead_slot_fill(baseline, candidate_snap),
        "confidence_uplift": confidence_uplift(baseline, candidate_snap),
        "fp": fp_proxy([ip for ip, _ in _mc.detail], benign),
        "other": other_pct(compute_other_distribution(src_obj, rng)),
    }
    # 详情增量读数(ADR 0027 决策 1,只测量不持门:verdict.assess 不读
    # DI_*):候选 ON 触达且 OFF 池已有命中地址上的家族/时间新细节占比。
    # 字典序接在 8 核心指标后,md 报告行/JSON metrics 同步出海。
    metrics.update(detail_increment_readout(baseline, candidate_snap,
                                            source_name,
                                            config.DETAIL_HORIZON_DAYS))
    # n-floor (spec §7): candidate-asserted (ip,type) pairs. Counts ONLY the
    # candidate's contribution so the floor actually protects niche sources
    # (counting any-source classifications would always exceed the floor).
    # #757:无 classification_type 类属性的源(全部 geo_asn 标量槽源)不产
    # 分类组,旧式计数恒 0;改数候选快照里 8 个标量合并字段 sources[]
    # 归因里的 (ip, 字段) 对(metrics.field_pairs,pairs() 的姊妹)。
    # 分流谓词 = 源级 classification_type 在场与否(与 _registry 观测门、
    # replay_diff.py 同款语义);带类型的源逐字节走旧路。
    if getattr(src_obj, "classification_type", None) is not None:
        candidate_touched = len(pairs(candidate_snap, source_name))
    else:
        candidate_touched = len(field_pairs(candidate_snap, source_name))
    # OC suspicion across all source pairs (advisory), fed by the D4 pairwise
    # OC table over the baseline snapshot (= full fleet minus the candidate).
    # Same-declared-cluster pairs (firehol x ipsum) are pre-filtered inside.
    flags = oc_suspicion_pairs(pairwise_oc(source_pair_sets(baseline)))
    from ipdb._registry import SOURCE_CATEGORIES
    category = SOURCE_CATEGORIES.get(source_name, "other")
    # W4:rc(record_count)与历史中位 → NO-DATA 前置判定(死源先告警,
    # 在 asset 早退/n-floor 之前;该路径不接 neutral/origin,T2 裁决既定)
    h = src_obj.health() if src_obj is not None else None
    verdict = assess(metrics, candidate_touched, flags, source_category=category,
                     rc=h.record_count if h is not None else None,
                     rc_history=_rc_history(source_name, Path(out_dir) / "model"))
    md, js = write_report(source_name, verdict, metrics, corpus, out_dir,
                          run_seed=run_seed, eval_env=eval_env(),
                          sampling_fingerprint=fingerprint(corpus.candidate_ips),
                          sampling_stats=sampling_stats,
                          candidate_touched_n=candidate_touched)
    return md, js, verdict


def _print_sampling_skip(js, source_name: str | None = None) -> None:
    """#747/#754:人读路径末尾打采样统计行(工件里键恒在,stdout 只在
    有跳过或有解压读取时占一行;行文案 = 任务书钦定「采样跳过: 二进制 N
    文件, 非法 token M;解压读取 G 文件(截断 T);非 IPv4/声明外网段
    K」;#1515 评审 P2-2/P3-4:开关与行尾加 non_ipv4_tokens)。source_name 缺省
    None(单源路径自名);--all 传源名,免得行被 grep/tail 单独拽出来时
    无主(评审建议 4)。"""
    try:
        st = json.loads(Path(js).read_text()).get("sampling_stats") or {}
    except (OSError, ValueError):
        return
    if (st.get("skipped_binary_files", 0) or st.get("invalid_ip_tokens", 0)
            or st.get("gz_files_read", 0) or st.get("gz_truncated_files", 0)
            or st.get("gz_failed_decompress_files", 0)
            or st.get("non_ipv4_tokens", 0)):
        prefix = f"  {source_name}: " if source_name else ""
        print(f"{prefix}采样跳过: 二进制 {st.get('skipped_binary_files', 0)} 文件, "
              f"非法 token {st.get('invalid_ip_tokens', 0)};"
              f"解压读取 {st.get('gz_files_read', 0)} 文件"
              f"(截断 {st.get('gz_truncated_files', 0)},"
              f"解压失败 {st.get('gz_failed_decompress_files', 0)} 文件,"
              f"只读解压体前 64 MiB 头部窗口);"
              f"非 IPv4/声明外网段 {st.get('non_ipv4_tokens', 0)}")


def _catalog_excluded(threat_srcs: list, keyset_errors: dict) -> int:
    """月报 catalog_excluded 口径(#1674 T6 PR-B,design-1674 §6 问题 5):
    键集取不到的源数。原口径「_path 为目录的源数」在解析器面下恒真
    (目录源已能枚举),计数失效。"""
    return sum(1 for s in threat_srcs if s.name in keyset_errors)


# #2144: 带值旗标(gate / sentinel)原链用 `is not None` 判「带了」:空串
# `--sentinel ""` 也算显式指定, 进各自 handler 报「no source named ''」;
# 其余 store_true 旗标用真值。统一真值会把空串挤到缺省单源行, 分发行为
# 变(评审 2154-r1 P2), 故两类分开判。
_VALUE_FLAGS = frozenset({"gate", "sentinel"})


def _raised(cfg: EvalConfig, flag: str) -> bool:
    v = getattr(cfg, flag)
    return v is not None if flag in _VALUE_FLAGS else bool(v)


# #2144: 主函数分发表 —— 一条命令一个 handler, 见 commands/ 包。
def main(argv=None, registry=None):
    # #489: mirror-sync 子动作先行分派(同步契约单源入口, 月轮三拉取面
    # 调用):动作词不是 source 名, 主 parser 的旗标面对它无意义;独立
    # 小 parser 免去主 parser 全家旗标的重量, 且零环境变量依赖。
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "mirror-sync":
        sys.exit(mirror_sync_cli(argv[1:]))
    cfg = load_config(argv)
    if cfg.gate:
        # P1-1 防线:gate 流程才看报告落点(其余子命令报告落镜像无害面另议)
        _warn_gate_report_in_mirror()
    # #2144: 有序分发表——表序即原 if 链序, 先命中先赢;表尾 flag=None
    # 行是缺省单源路径。handler 只吃 Ctx, 不再直接摸 main 局部名。
    row = next((r for r in COMMANDS
                if r.flag is not None and _raised(cfg, r.flag)),
               COMMANDS[-1])
    ctx = _prepare(row, cfg, argv, registry)
    rc = row.handler(ctx)
    if rc or row.always_exit:
        sys.exit(rc)


class Command(NamedTuple):
    """COMMANDS 表的一行:旗标 → handler + 三项按需准备开关。"""
    flag: str | None
    handler: Callable[[Ctx], int]
    needs_registry: bool
    needs_db: bool
    always_exit: bool


@dataclass
class Ctx:
    """handler 的全部视野(#2144):main 局部名经这里注入, handler 不摸
    main 的局部变量, 也不得顶层 import 本模块的六个缝名(测试打补丁的
    缝在 _prepare 的调用时取名, 见下)。不建注册表的行(needs_registry=False)
    的 refuse_private 恒为 None。"""
    cfg: EvalConfig
    argv: list[str]
    registry: object
    excluded: set
    refuse_private: Callable[[str, str], None] | None
    skip_private: set
    report_dir: Path
    report_dir_fn: Callable[[], Path]
    run_for_source: Callable
    run_readout: Callable
    registry_data_dir: Callable
    BenignChecker: type


def _prepare(row: Command, cfg: EvalConfig, argv: list[str],
             registry) -> Ctx:
    """按行开关逐项准备(#2144)。以下每个名字都在调用时从本模块全局
    取(不是定义时闭包捕获), 保住测试对 M.REPORT_DIR / M.run_for_source
    等打补丁的缝;guard 块与 load_db 块是原 main 正文原样搬入。"""
    excluded, _p_skip = set(), set()
    _refuse_private = None
    if row.needs_registry:
        # registry 参数缝(#1835):只给测试用,缺省 None = 生产行为不变
        # (pre-push 私名 patch 基线只许降不许升,#557 —— 新测试不再
        # monkeypatch M._real_registry,改传假注册表)。
        registry = _real_registry() if registry is None else registry

        # ── 评估面恒禁用(spec 2026-11-02 §3,honyport #272)────────────
        # eval_excluded 源全模式启动即强制禁用:θ/消融/verdict 不测它,锚点
        # 回归与融合级读数的 lookup 投票也不含它(toggle 通道与消融同款
        # in-memory 重赋值,不落盘)。honeyport 观测同时是真值语料组件
        # (ADR 0017),同源双用会自证,故评估面永不启用它;下方 --source/
        # --gate/--sentinel 对禁用源 fail-loud 拒跑(消融 finally 会 re-enable
        # 候选,恒禁用红线不允许该路径存在)。
        excluded = force_eval_excluded(registry)
        # 私源跳过面(#1835):拒跑集照 eval_excluded 同口径,逐点位点名拒。
        _p_excl, _p_skip = set(excluded), {
            s.name for s in _eval_source_faces(registry)[2]}
        if _p_skip:
            print(f"eval: private/data-directory sources skipped from "
                  f"benchmark: {', '.join(sorted(_p_skip))}", file=sys.stderr)

        def _refuse_private(name, json_hint):
            msg = (f"{name} is a private/data-directory source — excluded from "
                   f"the evaluation benchmark (rulings Q27, #1835)")
            if cfg.json:
                _json_error("private_source", msg, json_hint)
            print(f"拒绝: {msg}", file=sys.stderr)
            sys.exit(1)

        if cfg.source is not None and cfg.source in excluded:
            msg = (f"{cfg.source} is eval-excluded — evaluation is permanently "
                   f"disabled for this source (spec 2026-11-02 §3)")
            if cfg.json:
                _json_error("eval_excluded_source", msg,
                            "评估禁用源不进 θ/消融/verdict;查月报记分卡「评估禁用源」行")
            print(f"拒绝: {msg}", file=sys.stderr)
            sys.exit(1)
        if cfg.source is not None and cfg.source in _p_skip:
            _refuse_private(cfg.source,
                            "私源不进评估基准;查询面用 admin key 点名集合访问")
        if cfg.gate is not None and cfg.gate in _p_skip:
            _refuse_private(cfg.gate, "私源不进评估基准,接入关不收")
        if cfg.sentinel is not None and cfg.sentinel in _p_skip:
            _refuse_private(cfg.sentinel, "私源不进评估基准,哨兵探针不跑")

    if row.needs_db:
        if cfg.json:
            # --json 下前置失败也必须走 stdout JSON 信封,不许 stderr 裸栈(spec §5.2)
            try:
                registry.load_db()
            except Exception as e:
                _json_error("internal", f"load_db failed: {e}", _JSON_HINT)
        else:
            registry.load_db()

    return Ctx(cfg=cfg, argv=argv, registry=registry,
               excluded=excluded, refuse_private=_refuse_private,
               skip_private=_p_skip,
               report_dir=REPORT_DIR, report_dir_fn=report_dir,
               run_for_source=run_for_source, run_readout=run_readout,
               registry_data_dir=registry_data_dir,
               BenignChecker=BenignChecker)


COMMANDS: list[Command] = [
    # flag, handler, needs_registry, needs_db, always_exit(表序=原 if 链序)
    Command("temporal", temporal.temporal, False, False, False),
    Command("consensus_share", consensus_share.consensus_share, False, False, False),
    Command("truth_v2", truth_v2.truth_v2, False, False, False),
    Command("quality_contract", quality_contract.quality_contract, False, False, False),
    Command("exclusive", exclusive.exclusive, True, False, False),
    Command("keyed_scorecard", keyed.keyed_scorecard, True, False, False),
    Command("keyed_ablation", keyed.keyed_ablation, True, False, False),
    Command("keyed_overlap", keyed.keyed_overlap, True, False, False),
    Command("keyed_verdict_readout", keyed.keyed_verdict_readout, True, False, False),
    Command("keyed_verdict_worklist", keyed.keyed_verdict_worklist, True, False, False),
    Command("demand", verdict.demand, True, True, False),
    Command("rebuild", verdict.rebuild, True, True, False),
    Command("model", verdict.model, True, True, False),
    Command("audit", audit.audit, True, True, False),
    Command("anchors", anchors.anchors, True, True, True),
    Command("anchor_sweep", anchors.anchor_sweep, True, True, False),
    Command("agg_share", probes.agg_share, True, True, False),
    Command("sinkhole_probe", probes.sinkhole_probe, True, True, False),
    Command("anchor_readouts", anchors.anchor_readouts, True, True, False),
    Command("truth_v2_readout", truth_v2.truth_v2_readout, True, True, False),
    Command("positive_recall", positive_recall.positive_recall, True, True, False),
    Command("dsem", probes.dsem, True, True, False),
    Command("readout", readout.readout, True, True, False),
    Command("matrix_scan", matrix_scan.matrix_scan, True, True, True),
    Command("gate", gate.gate, True, True, False),
    Command("canary", gate.canary, True, True, True),
    Command("sentinel", sentinel.sentinel, True, True, True),
    Command("all", verdict.all_sources, True, True, False),
    # 表尾缺省单源路径(flag=None 恰此一行)
    Command(None, verdict.default_source, True, True, False),
]

if __name__ == "__main__":
    main()
