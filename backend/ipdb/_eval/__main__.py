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
import argparse
import json
import logging
import os
import random
import secrets
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable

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
from .corpus import (Corpus, build_benchmark, sample_source_ips_with_stats,
                     stable_seed)
from .exclusive import ControlAbort, DEFAULT_SEED
from .independence import oc_suspicion_pairs
from .metrics import (compute_other_distribution, mc, cg, conflict, oc,
                      fp_proxy, other_pct, confidence_uplift, dead_slot_fill,
                      pairs, field_pairs, detail_increment_readout)
from .origin import origin_map
from .pairwise import pairwise_oc, source_pair_sets
from .report import write_report
from .suite import run_suite, write_model_report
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


@contextmanager
def _gate_env():
    """--gate/--canary CLI 的 env 钉(S37;run_gate/run_canary 内嵌 pin 的
    CLI 前置同款, T4/T7 pin 先例):CLI 先钉 gate 使 call-time report_dir()
    解析进 base/gate —— 否则未设 env 时报告落 dev 目录却带 gate 标签(S37
    跨 env 混读)。显式 monthly/dev → fail-loud 拒跑(内嵌 pin 同语义);
    退出还原。"""
    prev = os.environ.get("IP_RADAR_EVAL_ENV")
    if prev not in (None, "gate"):
        raise ValueError(f"IP_RADAR_EVAL_ENV={prev!r}: gate 族命令必须跑在 "
                         "env 'gate' (S37 fail-loud)")
    if prev is None:
        os.environ["IP_RADAR_EVAL_ENV"] = "gate"
    try:
        yield
    finally:
        if prev is None:
            del os.environ["IP_RADAR_EVAL_ENV"]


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


def _gate_cli_fail(rc: int, code: str, message: str, hint: str,
                   as_json: bool) -> None:
    """gate 族子命令失败出口:--json → stdout JSON 信封(§5.2);否则 stderr
    清洁行 + 退出码(退出码契约见各 handler 注释, 不裸栈)。"""
    if as_json:
        _json_error(code, message, hint, rc=rc)
    print(f"拒绝: {message}\n  ({hint})", file=sys.stderr)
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


def _load_prev_action_block(out_dir: Path) -> tuple[list, dict]:
    """上轮 action-block.json → (ActionItem 列表, header dict); 缺文件 →
    ([], {}); 坏 JSON 直接炸 —— 静默清零会丢整月携带项, 必须响。"""
    from .monthly import ActionItem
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
    from .keysets import _source_ips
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
    from dataclasses import asdict
    from datetime import date, datetime, timezone
    from .assets import load_asset
    from .disclosures import render_disclosures
    from .keysets import _source_ips, export_source_keysets, long_memory_ips
    from .layer_builders import PER_SOURCE_N, build_all_monthly, non_vpn_resolvers
    from .layered import assemble_four_layers, epsilon_sensitivity, layered_readout
    from .monthly import (compose_action_block, compose_monthly_md,
                          load_anchor_green, load_discover_exclusivity,
                          load_discover_proposals, load_dispositions,
                          load_leg_status, load_prev_northstar,
                          northstar_record, render_anchor_oc,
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
    from .._ops_store import ops_root  # #210 T4:发现轨北星读面 ops 树根(单源)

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
    # 零退出码零 CI 面, 与回归轨(--anchors 失败 sys.exit(1))双轨分立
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
    from .truth_v2_readout import render_truth_v2_appendix
    truth_v2_lines = render_truth_v2_appendix(
        load_truth_v2_readout(out_dir / "model"))
    # 召回(阳性锚)节(#350): 读最新腿工件嵌月报(truth_v2 附录同律:
    # 本管线只读工件, 件由 quality-contract recall-positive-anchors 腿
    # 先于本腿落 model/);只测量不持门, 缺件 → None → N/A 哨兵
    from .positive_recall import render_positive_recall_section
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
    from .conflict_events import (load_conflict_events,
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
                                oc_latest=_oc_latest(out_dir),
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
        face_lines=face_lines)
    md_path = out_dir / f"monthly-{run_id}.md"
    md_path.write_text(md, encoding="utf-8")
    (out_dir / "action-block.json").write_text(json.dumps(
        {"header": {"run_id": run_id, "run_seed": run_seed,
                   "eval_env": eval_env(), "today": today.isoformat(),
                   "epsilon": eps, "corpus": corpus},
         "items": [asdict(i) for i in items]},
        indent=1, ensure_ascii=False), encoding="utf-8")
    return md_path, items, readout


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
    if cfg.temporal:
        from .temporal import temporal_report
        rep = temporal_report(REPORT_DIR / "model", out_dir=REPORT_DIR)
        if rep["n_rounds"] < 2:
            if cfg.json:
                print(json.dumps({"error": {"code": "insufficient_rounds",
                      "message": "insufficient rounds (need >= 2)",
                      "hint": "每月 --model 落盘后轮次自然累积"}}, ensure_ascii=False))
            else:
                print("insufficient rounds")
            sys.exit(2)
        if cfg.json:
            print(json.dumps(rep, ensure_ascii=False, indent=1))
            return
        print(f"temporal λ_s: {rep['n_rounds']} rounds, "
              f"{len(rep['windows'])} windows")
        for w in rep["windows"]:
            skip = f"  skipped: {', '.join(w['skipped'])}" if w["skipped"] else ""
            print(f"  window {w['from']} -> {w['to']}{skip}")
            rows = sorted(w["per_source"].items(),
                          key=lambda kv: (-(kv[1]["lam"] if kv[1]["lam"] is not None
                                            else -1.0), kv[0]))
            for s, st in rows:
                lam = f"{st['lam']:.3f}" if st["lam"] is not None else "—"
                ci = (f"[{st['ci_lo']:.3f}, {st['ci_hi']:.3f}]"
                      if st["ci_lo"] is not None else "—")
                print(f"    {s:<20} n={st['n_uniq']:<5} k={st['n_conf']:<4} "
                      f"λ={lam} {ci}")
        pre = rep["preregistration"]
        fmt = lambda v: f"{v:.3f}" if v is not None else "—"
        print(f"  preregistration: above λ={fmt(pre['above']['lam'])} "
              f"vs below λ={fmt(pre['below']['lam'])}, "
              f"Fisher p={pre['fisher_p']:.4f}, direction={pre['direction']}")
        print(f"  report: {rep.get('report_path')}")
        return

    # ── --consensus-share 源可靠度试算腿(#544 C)──────────────
    # 只读已落盘 model 历史,不碰 registry/DB —— 前置于 load_db(--temporal
    # 同律)。坏输入族(缺件/过旧/坏 JSON/无 pairs)→ StaleModelInput →
    # 人话 stderr + rc=2;其余非 0 = 崩溃。0 = 读数件落盘(不论 F 码——
    # 撑不住/没增量是读数不是红,观测腿律)。
    if cfg.consensus_share:
        from .consensus_share import (StaleModelInput, consensus_share_report,
                                      write_artifacts)
        try:
            rep = consensus_share_report(REPORT_DIR / "model")
            jpath, mpath = write_artifacts(rep, REPORT_DIR)
        except StaleModelInput as e:
            print(f"consensus-share: {e}", file=sys.stderr)
            sys.exit(2)
        if cfg.json:
            print(json.dumps(rep, ensure_ascii=False, indent=1))
            return
        c = rep["criteria"]
        rank = c["rank_vs_declared"]
        st = c["stability"][-1] if c["stability"] else None
        v = rep["trial_verdict"]
        print(f"consensus-share: {v['code']} —— {v['message']}")
        print(f"  与声明排序相容: ρ={rank['spearman']:.3f} "
              f"(线 ≥ {rank['threshold']}, n={rank['n']}, "
              f"{'过' if rank['pass'] else '不过'})")
        if st:
            med = st['median_abs_delta']
            print(f"  跨轮稳定: τ-b={st['kendall_tau_b']:.3f}, "
                  f"|Δs| 中位={med:.3f}, n={st['n']} "
                  f"({'过' if st['pass'] else '不过'})")
        else:
            print("  跨轮稳定: 只有一轮可算,未测")
        s = c["sample"]
        print(f"  样本: 多票章 {s['n_multi_vote']}, 够样本组 "
              f"{s['n_eligible_groups']} "
              f"({'过' if s['pass'] else '不过: ' + ';'.join(s['fail_reasons'])})")
        print(f"  artifacts: {jpath}")
        print(f"             {mpath}")
        return

    # ── --truth-v2 真值语料 v2 构建器(ADR 0017/#260 T1)──────────
    # 纯文件面(周快照 CSV + rir 数据面 + scanner csv), 不碰 registry/
    # DB → 前置于 load_db(--temporal 同律);坏输入族(缺件/坏快照/坏
    # 组件拼写)→ §5.2 信封 rc=2(--matrix-scan 先例);全部组件不过闸 =
    # 合法读数(哨兵件), rc 恒 0(ADR 0017 §4: 不足=不装配不 raise)。
    if cfg.truth_v2:
        from .truth_v2 import run_truth_v2
        comps: dict[str, Path] = {}
        for spec in cfg.truth_v2_component or []:
            name, eq, d = spec.partition("=")
            if not eq or not name or not d:
                msg = (f"bad --truth-v2-component {spec!r}: 期望 NAME=DIR")
                if cfg.json:
                    _json_error("truth_v2_failed", msg,
                                "例: --truth-v2-component smallbox=dev/truth-v2/snapshots",
                                rc=2)
                print(f"拒绝: {msg}", file=sys.stderr)
                sys.exit(2)
            if name in comps:
                msg = f"duplicate --truth-v2-component {name!r}"
                if cfg.json:
                    _json_error("truth_v2_failed", msg,
                                "每组件只传一次", rc=2)
                print(f"拒绝: {msg}", file=sys.stderr)
                sys.exit(2)
            comps[name] = Path(d)
        data_dir = registry_data_dir()
        try:
            res = run_truth_v2(
                comps,
                rir_dir=(Path(cfg.rir_dir) if cfg.rir_dir
                         else data_dir / "rir_delegated"),
                scanner_csv=(Path(cfg.scanner_csv) if cfg.scanner_csv
                             else data_dir / "scanner_ranges.csv"),
                allowlist=(Path(cfg.ops_allowlist)
                           if cfg.ops_allowlist else None),
                out_root=report_dir() / "truth-v2",   # 产物按 report_dir 约定
                eval_env=eval_env())
        except (ValueError, OSError) as e:
            if cfg.json:
                _json_error("truth_v2_failed", str(e),
                            "核对快照/rir/scanner 输入路径与文件格式", rc=2)
            print(f"拒绝: {e}", file=sys.stderr)
            sys.exit(2)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False, indent=1))
        else:
            gate = ", ".join(
                f"{n}:{'pass' if st['gate_passed'] else 'FAIL'}"
                f"({st['member_count']})" for n, st in res["components"].items())
            print(f"truth-v2: {res['status']} version={res['version']} "
                  f"members={res['member_count']} "
                  f"window={res['window']['start']}..{res['window']['end']}")
            print(f"  component-gate(≥1000): {gate}")
            print(f"  out: {res['out_dir'] if 'out_dir' in res else res['asset_dir']}")
        # 构建腿摘要件(monthly_eval.sh 报告族写者, #262 T3 接线):
        # published/哨兵两态恒落 model/truth-v2-build-<ts>.json —— 写者
        # 身份≠门身份, rc 恒 0 语义不变;坏输入族早退(rc=2)不落件 =
        # 族缺员即死把关, 与 anchor-readouts「崩溃即工件缺席」同语义。
        import datetime as _dt
        d = report_dir() / "model"
        d.mkdir(parents=True, exist_ok=True)
        ts = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        build_art = d / f"truth-v2-build-{ts}.json"
        build_art.write_text(json.dumps(
            {"kind": "truth_v2_build", "eval_env": eval_env(),
             "generated_utc": _dt.datetime.now(
                 _dt.timezone.utc).isoformat(timespec="seconds"),
             **{k: v for k, v in res.items()
                if k in ("status", "version", "member_count", "window",
                         "components")},
             "out": str(res["out_dir"]) if "out_dir" in res
             else str(res["asset_dir"])},
            ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"  artifact: {build_art}")
        return

    # ── --quality-contract 质量要求表 runner(ADR 0021/#349)──────────
    # 纯编排面:腿=subprocess 调旧子命令(行为不改)或包内函数;本命令
    # 不碰 registry/DB(前置于 _real_registry/load_db,--temporal/--truth-v2
    # 同律)。rc 0=报告产出(腿红态在报告内,failures 面留痕,编排面不持
    # 门);rc 2=契约表/参数不合法(fail loud,§5.2 信封同款)。
    if cfg.quality_contract:
        from .contract import ContractError, run_contract
        params: dict[str, str] = {}
        for kv in cfg.contract_param or []:
            key, eq, val = kv.partition("=")
            if not eq or not key:
                msg = f"bad --contract-param {kv!r}: 期望 K=V"
                if cfg.json:
                    _json_error("bad_contract_param", msg,
                                "例: --contract-param FEED_FILE=/tmp/feed.txt",
                                rc=2)
                print(f"拒绝: {msg}", file=sys.stderr)
                sys.exit(2)
            params[key] = val
        try:
            report = run_contract(cfg.contract_path, params=params,
                                  out_dir=REPORT_DIR)
        except ContractError as e:
            if cfg.json:
                _json_error("bad_contract", str(e),
                            "核对契约表: schema quality-contract/1,字段 "
                            "id/dimension/metric/oracle/expectation/verdict/"
                            "track/trigger/provenance", rc=2)
            print(f"拒绝: 契约表不合法: {e}", file=sys.stderr)
            sys.exit(2)
        if cfg.json:
            print(json.dumps({"summary": report["summary"],
                              "paths": report.get("paths")},
                             ensure_ascii=False, indent=1))
        else:
            s = report["summary"]
            print(f"quality-contract: {s['n_rows']} 行,读数 {s['n_ok']}"
                  f"/无读数 {s['n_no_reading']}/失败 {s['n_failures']};"
                  f"gate {s['n_gate_pass']}/{s['n_gate_total']} 过")
            if report.get("paths"):
                print(f"  artifacts: {report['paths']['json']}")
                print(f"             {report['paths']['md']}")
            for f in report["failures"]:
                print(f"  FAILURE [{f['id']}] {f['error']}")
        return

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

    # ── --exclusive 排他率探针(2026-10-18 malicious-ip 82.7%/ziyadnz 44.7%
    # 两起翻案 /tmp 探针产品化;协议逐字见 exclusive.py 模块注释)────────
    if cfg.exclusive:
        from ipdb._sources.infra_services import InfraServicesSource
        # 只读装载(audit_same_start.py 判例):投影自愈是写路径,load_db 前置 no-op
        InfraServicesSource._sync_projection = lambda self: None
        from .exclusive import run as exclusive_run
        ctrl = next((s for s in registry.sources
                     if s.name == "binarydefense"), None)
        cpath = Path(getattr(ctrl, "_path", "")) if ctrl is not None else None
        if cpath is None or not cpath.is_file():
            msg = ("ABORT: control failed —— binarydefense 原始文件缺失"
                   "(数据面未物化或 IP_RADAR_DATA_DIR 错位),不出数字")
            if cfg.json:
                _json_error("control_failed", msg,
                            "先 materialize_source.sh binarydefense 或核对数据目录", rc=2)
            print(msg, file=sys.stderr)
            sys.exit(2)
        if cfg.json:
            try:
                registry.load_db()
            except Exception as e:
                _json_error("internal", f"load_db failed: {e}", _JSON_HINT)
        else:
            registry.load_db()
        try:
            res = exclusive_run(cfg.exclusive, registry.lookup,
                                seed=cfg.seed, control_path=cpath,
                                sample_n=cfg.sample_n)
            # 外部阳性对照(#1357):并列池内对照(binarydefense,自证
            # 循环)之外加一组独立对照;取不到 → 报告写明,不当成 0 条
            # 覆盖。探针主流程不因外部对照失败而挂。
            from . import external_control as _ext
            _ext.attach_to_result(res, registry.lookup)
        except ControlAbort as e:
            if cfg.json:
                _json_error("control_failed", str(e), _JSON_HINT, rc=2)
            print(str(e), file=sys.stderr)
            sys.exit(2)
        except (ValueError, OSError) as e:
            # abort 族:空 feed 零键(空分母不冒充 0)+ feed 文件缺失/不可读
            # (终审 I-1 2026-10-18,OSError 含 IsADirectoryError,str 自带
            # 路径),§5.2 要信封不裸栈;消息含 feed 路径可有数字
            # (no-digit 约束只及对照闸)
            if cfg.json:
                _json_error("bad_feed", str(e), _JSON_HINT, rc=2)
            print(str(e), file=sys.stderr)
            sys.exit(2)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False, indent=1))
        else:
            c = res["control"]
            print(f"[control] binarydefense {c['hits']}/{c['n']} 池命中")
            # 口径标注(§1.7,#1886):全量无抽样误差;抽样带 95% 半宽
            manner = ("全量" if res["method"] == "full" else "抽样")
            # #1905 评审 P1-3:[sample] 行的抽样文案与全量一样有断言钉
            # (test_cli_exclusive_sampled_line / _sample_n_zero_full)
            print(f"[sample] feed {res['feed_unique_keys']} uniq → "
                  f"{manner} {res['sampled']} (seed={res['seed']}, "
                  f"口径={res['method']})")
            rate_txt = f"{res['exclusive_rate']:.1%}"
            if res["method"] != "full":
                rate_txt += f" ± {res['exclusive_rate_margin']:.1%}"
            print(f"[result] 独占(池无任何指控)= {res['exclusive']}/{res['sampled']} "
                  f"= {rate_txt}   池已覆盖 = "
                  f"{res['covered']}/{res['sampled']}")
            print("[coverers] 覆盖源归因:")
            for s, k in res["coverage_sources"].items():
                print(f"    {s:<24} {k}")
            print(f"[exclusive-sample] {res['exclusive_sample']}")
            for ln in _ext.external_control_text(res):
                print(ln)
        return

    # ── --keyed-overlap / --keyed-scorecard(#1012 E0/E1)──────────
    # 只读证据索引,不调 load_db():重合与独占只读键集就能算(设计稿
    # §3.2),不跑融合;也不在 --exclusive 里分支——#1012 验收要 IP
    # 输出与改前逐字相同,--exclusive 的代码路径不多一个分支最容易证明。
    if cfg.keyed_scorecard:
        import ipdb._registry as _regmod
        from . import keyed_evidence as _ke
        # 只引模块取属性:在 main() 里 from-import ControlAbort 会把该名
        # 变成本函数局部变量,把前面 --exclusive 分支的 except ControlAbort
        # 打成 UnboundLocalError(exclusive.py 同名异常两处共用)。
        try:
            res = _ke.run_scorecard(_regmod, asof=cfg.asof)
        except _ke.NoKeyStore as e:
            if cfg.json:
                _json_error("no_key_store", str(e), _NO_KEY_STORE_HINT, rc=2)
            print(str(e), file=sys.stderr)
            sys.exit(2)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False, indent=1))
        else:
            print(_ke.scorecard_text(res))
        return

    # ── --keyed-ablation(#1401 E2)─────────────────────────
    # 比 --keyed-scorecard 重:要调 lookup_key_with_input 跑融合(设计
    # 稿 §1.3;source.query_key 直接读证据索引,本分支不调 load_db()),
    # 但只报数不设线,同样不写文件。--asof 同记分卡:时钟锚,同数据
    # 同 asof 两遍逐字节相同。registry 参数传模块本身(#1421 评审 P1-2:
    # _real_registry 的 namespace 只剥了 eval_excluded、没剥用户禁用
    # 源,禁掉的带域名 / 网址 / 哈希的源会混进池并被消融的 finally 强制复开;与相邻
    # --keyed-scorecard / --keyed-overlap 同款传 _regmod)。
    if cfg.keyed_ablation:
        import time as _time

        import ipdb._registry as _regmod
        from . import keyed_ablation as _ka
        try:
            _now = int(cfg.asof) if cfg.asof is not None else int(_time.time())
            res = _ka.run_keyed_ablation(
                # P3-3(#1421 复审):传已算好的 _now 而非 cfg.asof,
                # 省略 --asof 时产物 asof 也等于查询实际用的锚,
                # 不再在 _collect 之后第二次取钟。带 --asof 行为不变。
                _regmod, asof=_now,
                lookup_key_with_input=lambda key, _n=_now:
                    _regmod.lookup_key_with_input(
                        key, asof=_n, enforce_key_types=False)[0],
                toggle=lambda name, enabled:
                    _ka.in_memory_toggle(_regmod, name, enabled))
        except _ka.NoKeyStore as e:
            if cfg.json:
                _json_error("no_key_store", str(e), _NO_KEY_STORE_HINT, rc=2)
            print(str(e), file=sys.stderr)
            sys.exit(2)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False, indent=1))
        else:
            print(json.dumps(res["caveats"], ensure_ascii=False, indent=1))
            for c in res["candidates"]:
                print(f"[{c['source']}]")
                for kind, r in c["kinds"].items():
                    share = r["accusation_lost_share"]
                    share_s = "null" if share is None else f"{share:.1%}"
                    print(
                        f"  {kind:<7} keys={r['n_keys']:<5} pairs={r['n_pairs']:<5} "
                        f"lost={r['accusation_lost']} ({share_s})  "
                        f"only={r['only_key_named']}  gain={r['corroboration_gain']}  "
                        f"own={r['own_pairs']} "
                        f"corr_open={r['own_pairs_corroborated_open']} "
                        f"corr_off={r['own_pairs_corroborated_off']}")
        return

    if cfg.keyed_overlap:
        import ipdb._registry as _regmod
        from . import keyed_evidence as _ke
        try:
            res = _ke.run_overlap_probe(_regmod, cfg.keyed_overlap,
                                        seed=cfg.seed,
                                        # #1539:缺省排除候选自身,
                                        # --include-self 保留旧行为;
                                        # --self-source 显式点名(评审 P1-1)
                                        exclude_self=not cfg.include_self,
                                        self_sources=cfg.self_source)
        except _ke.ControlAbort as e:
            if cfg.json:
                _json_error("control_failed", str(e), _JSON_HINT, rc=2)
            print(str(e), file=sys.stderr)
            sys.exit(2)
        except (ValueError, OSError) as e:
            # abort 族:零候选键(空分母不冒充 0)+ feed 文件缺失/不可读
            if cfg.json:
                _json_error("bad_feed", str(e), _JSON_HINT, rc=2)
            print(str(e), file=sys.stderr)
            sys.exit(2)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False, indent=1))
        else:
            print(_ke.overlap_text(res))
        return

    # ── --keyed-verdict-readout(#1030 E4a / #1403)──────────
    # 只读裁决文件(key_verdicts.jsonl,路径已定;首批行——E0 试运行批 10 条——已由 #1423 入仓),
    # 不碰证据索引、不跑融合、不抓任何链接 → 前置于 load_db(--keyed-scorecard 同律)。
    if cfg.keyed_verdict_readout:
        from . import key_verdicts as _kv
        try:
            res = _kv.readout(cfg.keyed_verdict_file or _kv.VERDICTS_FILE)
        except (OSError, ValueError) as e:
            # 裁决文件损坏 / 是目录等:--json 下不许裸栈(--keyed-scorecard 同律,评审 P3-6)
            if cfg.json:
                _json_error("bad_verdict_file", str(e), _READONLY_HINT, rc=2)
            print(str(e), file=sys.stderr)
            sys.exit(2)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False, indent=1))
        else:
            print(_kv.readout_text(res))
        return

    # ── --keyed-verdict-worklist(#1404 E4b)──────────────────────
    # 只读证据索引与原始文件,不调 load_db()(与 --keyed-scorecard 同缝);
    # 零网络调用 —— 系统永远不抓链接,出处页由核对人自己打开(Q18/任务书)。
    if cfg.keyed_verdict_worklist:
        import ipdb._registry as _regmod
        from . import key_verdict_worklist as _kvw
        try:
            res = _kvw.run(cfg.batch, registry=_regmod, out_dir=cfg.out,
                           order=cfg.order)
        except (_kvw.NoKeyStore, ValueError) as e:
            if cfg.json:
                _json_error("bad_worklist_request", str(e), _READONLY_HINT, rc=2)
            print(str(e), file=sys.stderr)
            sys.exit(2)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False, indent=1))
        else:
            print(_kvw.worklist_text(res))
        return

    if cfg.json:
        # --json 下前置失败也必须走 stdout JSON 信封,不许 stderr 裸栈(spec §5.2)
        try:
            registry.load_db()
        except Exception as e:
            _json_error("internal", f"load_db failed: {e}", _JSON_HINT)
    else:
        registry.load_db()

    if cfg.demand:
        from .demand import run as demand_run
        print(demand_run(registry.lookup, registry.sources,
                         as_json=cfg.json))
        return
    if cfg.rebuild:
        bench = build_benchmark(registry.sources, config.CORPUS_PER_TYPE_N)
        bench.save(CORPUS_PATH)
        print(f"rebuilt corpus -> {CORPUS_PATH}")
        return
    if cfg.model:
        from ipdb._merge import SOURCE_RELIABILITY
        corpus = _load_corpus()
        # W0 层1:自采样偏差治理 —— 语料成员在源 raw 文件内的佐证剔除
        origin = origin_map(registry.sources, corpus.all_ips())
        # 矩阵断言段接线(ADR 0003 Task 3):--assets-dir 缺省同
        # --matrix-scan/run_readout 四层资产根(跨 env 共享事实);
        # 断言分级 = violation 失败级 check / pending 警示行(套件
        # report_checks 段),不重跑语料只跑矩阵扫描段。
        result = run_suite(registry.lookup, corpus,
                           declared_r=dict(SOURCE_RELIABILITY), origin=origin,
                           sources=registry.sources,
                           matrix_assets=(Path(cfg.assets_dir) if cfg.assets_dir
                                          else _ASSETS_ROOT_DEFAULT))
        md, js = write_model_report(result, REPORT_DIR)
        if cfg.json:
            print(Path(js).read_text())
        else:
            print(f"model suite: "
                  f"{sum(1 for c in result['checks'].values() if c['pass'])}"
                  f"/{len(result['checks'])} checks pass\n  report: {md}")
        return
    if cfg.audit:
        # T8（T14 缓议清偿）：audit 升格报告族写者 —— audit_report 落
        # model/audit-<ts>.json；stdout/退出码位等价（advisory 不拦）
        # #569 第二张：--keysets-dir 缺省拼装在调用方（月轮脚本执行行
        # 不用改，REPORT_DIR 在月轮里就是报告根）；无快照不报错不回退。
        from .audit import SKIP_BAD_META, audit_report
        keysets_dir = (Path(cfg.keysets_dir) if cfg.keysets_dir
                       else REPORT_DIR / "keysets-full")
        res = audit_report(REPORT_DIR / "model", out_dir=REPORT_DIR,
                           keysets_dir=keysets_dir)
        ks = res["keyset"]
        # #731:rc=2 只对「全部轮被跳过且至少一轮是 schema 类原因」——
        # 典型 = 把 --keysets-dir 指到月报裸单元键集 backend/data/eval/
        # keysets/(meta 可读但没有 schema.version),操作失误要有响;
        # 纯坏 meta 全跳过维持 #569 裁决 rc 0 + 老提示(没证据不是
        # 检查不过)。提示串在 audit.py 的 reason 里拼好,这里只透传,
        # 不重拼(两份同文案 = 抄一份漂移一份)。报告已落盘(证据不灭)。
        # 目录缺 / 本来就没有快照不在此列(首轮常态,走下方「没有快照」
        # 提示,rc 恒 0)。
        if not ks["available"] and any(
                w != SKIP_BAD_META
                for w in ks.get("skipped_reasons", {}).values()):
            print(ks["reason"], file=sys.stderr)
            if cfg.json:
                print(json.dumps(res, ensure_ascii=False, indent=1))
            sys.exit(2)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False, indent=1))
        else:
            print("lineage audit (advisory):")
            if not ks["available"]:
                # #569:没证据不是检查不过,报告照写、这里只提示
                print("  本轮没有全量键集快照,只有语料对照读数"
                      f"({ks.get('reason', '')})")
            else:
                th = ks["thresholds"]
                print(f"  全量快照: {res['n_rounds_full']} 轮 "
                      f"(run {ks['run_id']};阈值 shared>="
                      f"{th['MIN_SHARED_FULL']}/contain>="
                      f"{th['CONTAIN_FULL']}/flow>={th['FLOW_MIN']}"
                      f"@{th['FLOW_ASYM']}x;耗时 {ks['seconds']}s;"
                      f"峰值内存 {ks['max_rss_mib']}MiB)")
            print(f"  rounds (corpus 对照): {res['corpus']['n_rounds']}")
            for s in res["recommended_derived"]:
                print(f"  {s}: " + "; ".join(
                    f"<= {u} (flow {fab}:{fba}, contain {c:.2f})"
                    for u, fab, fba, c in res["relations"][s]))
            c3 = res["c3"]
            if c3.get("state") == "insufficient_evidence":
                # #569 裁决⑤:快照不足 3 轮 = 证据不够,不算检查不过
                print(f"  C-3: 证据不够(全量快照 {res['n_rounds_full']} 轮,"
                      f"要 3 轮)")
            elif c3.get("state") == "no-snapshot":
                pass   # 第一行已提示,不再重复打 C-3
            else:
                # 召回可能为 null(声明表空,no-declared-pairs):没
                # 有已声明对就没法算召回,不冒充 0.00
                recall = c3["recall"]
                rs = "n/a(没有已声明对)" if recall is None else f"{recall:.2f}"
                print(f"  C-3: {'PASS' if c3['pass'] else 'CHECK'} "
                      f"(false accusations: {c3['false_accusations']}, "
                      f"known-missing: {c3['missing_known']}, "
                      f"recall: {rs})")
        return
    if cfg.anchors:
        # T8（T14 缓议清偿）：anchors 升格报告族写者 —— anchors_report 落
        # model/anchors-<ts>.json（失败也落盘，证据不灭）；stdout/退出码位等价
        from .anchors import ANCHORS, anchors_report
        fails = anchors_report(registry.lookup, out_dir=REPORT_DIR)
        if cfg.json:
            print(json.dumps({"failures": fails}, ensure_ascii=False))
        else:
            for f in fails:
                print(f"ANCHOR FAIL {f['ip']} ({f['expect']}): {f['reason']}")
            total = len(ANCHORS)
            print(f"anchors: {total - len(fails)}/{total} pass")
        sys.exit(1 if fails else 0)
    if cfg.anchor_sweep:
        # ops 轮 ANCHOR-SWEEP 求值面(#182):失败=finding 不持门(rc 恒 0);
        # 判定门腿=--anchors(月轮 sys.exit(1)),双轨分立(ADR 0008 决策2)。
        # stdout 恰为 sweep JSON(--anchors 纯 JSON 同纪律,无杂行);不落盘
        # (巡检件由管线步落轮目录 08-anchor-sweep.json,本面只出读数)。
        from .anchors import anchor_sweep
        sweep = anchor_sweep(registry.lookup)
        if cfg.json:
            print(json.dumps(sweep, ensure_ascii=False, indent=1))
        else:
            for r in sweep["results"]:
                if not r["ok"]:
                    print(f"ANCHOR FINDING {r['ip']} ({r['expect']}): "
                          f"{r['reason']} verdict={r['verdict']} "
                          f"confidence={r['confidence']} "
                          f"accusers={','.join(a['source'] for a in r['accusers']) or '-'}")  # #1258:accusers 项已带归因字段,文本面仍只列源名
            print(f"anchor_sweep: {sweep['n_total'] - sweep['n_fail']}"
                  f"/{sweep['n_total']} pass (findings do not gate)")
        return
    if cfg.agg_share:
        # 印证对聚合器占比披露(spec #180 Q4;issue #183):只测量不持门
        # (回归轨/能力轨分立,ADR 0008 决策 2)—— exit 恒 0,报告照落。
        from .agg_share import run_agg_share
        res = run_agg_share(registry, out_dir=REPORT_DIR)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False))
        else:
            share = res["derived_vote_share"]
            print(f"agg-share: probed {res['n_probe']} IPs, "
                  f"corroborated groups {res['n_corroborated_groups']}, "
                  f"derived vote share {share}, "
                  f"pure-derived echo groups {res['n_pure_derived_groups']}")
        return
    if cfg.sinkhole_probe:
        # sinkhole 污染探针(ADR 0013/#233 T2):只测量不持门(同 agg-share
        # 律,ADR 0008 决策 2)—— exit 恒 0,报告照落;月轮接线归 T4。
        from .sinkhole_probe import run_sinkhole_probe
        res = run_sinkhole_probe(registry, out_dir=REPORT_DIR)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False))
        else:
            print(f"sinkhole-probe: probed {res['n_probe']} IPs, "
                  f"sinkhole members {res['n_members']} "
                  f"(cidr {res['n_members_cidr']}, ip {res['n_members_ip']}), "
                  f"polluted sources {len(res['polluted_sources'])}")
        return
    if cfg.anchor_readouts:
        # 锚读数族双读数(#233 交付块3,ADR 0013):只测量不持门——
        # exit 恒 0,读数工件照落;单旗双读数 = 同族同装载面同月轮腿
        # (票块3「两读数+月轮腿」一腿),拆旗无独立运维价值。
        from .anchor_readouts import run_anchor_readouts
        res = run_anchor_readouts(registry, out_dir=REPORT_DIR)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False, default=str))
        else:
            fp = res["clean_anchor_fp"]
            print(f"anchor-fp: {fp['k']}/{fp['n']} clean anchors accused "
                  f"(fp_rate={fp['fp_rate']}, CP95 "
                  f"[{fp['cp95']['lo']}, {fp['cp95']['hi']}]; 只测量不持门)")
            sr = res["scanner_recall"]
            if sr["status"] == "ok":
                print(f"scanner-recall: {sr['k_hit']}/{sr['n_probe']} "
                      f"probed members recalled (recall={sr['recall']}, "
                      f"CP95 [{sr['cp95']['lo']}, {sr['cp95']['hi']}], "
                      f"leave-out {sr['leave_out']}, "
                      f"self_echo={sr['n_self_echo']}; 只测量不持门)")
            else:
                print("scanner-recall: scanner_ranges CSV 缺失——"
                      "显式缺层不报 0")
        return
    if cfg.truth_v2_readout:
        # v2 读数腿(#261 T2 + #262 T3): 只观测不持门 —— 无阈值、不进
        # 回归族、缺件/哨兵态 rc 恒 0(观测腿律)。一腿三工件(anchor-
        # readouts 一腿双工件先例): ①附录读数 model/truth-v2-readout-
        # <ts>.json(run_readout 读最新件嵌月报附录节, northstar 读 anchors
        # 工件同律: 件先于月报落盘);②并排对照 model/truth-v2-parallel-
        # <ts>.json(同轮 Hornet/v2 双卷实算 + 33 锚回归单跑共用);③换卷
        # 触发判定 model/truth-v2-swap-<ts>.json(输入=逐轮锚回归工件,
        # 判定不触发任何自动动作, 人裁执行)。构建/读数两腿已入
        # monthly_eval.sh LEG_ORDER(2026-11-01 #262 T3 接线, 腿序注释
        # 见彼处)。坏出版件照炸 = 操作失败族(不装假零, sinkhole_probe
        # 同款立场)。
        from .truth_v2_readout import run_truth_v2_readout
        from .truth_v2_parallel import run_truth_v2_parallel, run_truth_v2_swap
        # report_dir() call-time 解析(REPORT_DIR 常量 import 期冻结,
        # 测试 monkeypatch env 后常量不会跟着变 —— truth-v2 构建器 handler
        # 同律)
        rd = report_dir()
        res = run_truth_v2_readout(registry, out_dir=rd)
        par = run_truth_v2_parallel(
            registry, out_dir=rd,
            assets_root=(Path(cfg.assets_dir) if cfg.assets_dir
                         else None))
        swap = run_truth_v2_swap(
            rd / "model", out_dir=rd,
            assets_root=(Path(cfg.assets_dir) if cfg.assets_dir
                         else None))
        if cfg.json:
            print(json.dumps({"readout": res, "parallel": par, "swap": swap},
                             ensure_ascii=False, indent=1))
        else:
            r = res.get("readout") or {}
            if res["status"] == "published":
                th = r["theta_hat_pool"]
                th_s = (f"{th['value']:.4f}" if th["value"] is not None
                        else "N/A")
                print(f"truth-v2-readout: {res['status']} "
                      f"version={res['corpus']['version']} "
                      f"members={res['corpus']['member_count']} "
                      f"hits={r['hits']}/{res['corpus']['member_count']} "
                      f"θ̂试算={th_s} 独证={len(r['unique_accusations'])} "
                      f"全池无指控={len(r['blind_spots'])}(只观测不持门)")
            else:
                print(f"truth-v2-readout: {res['status']} → "
                      f"附录 N/A(只观测不持门)")
            print(f"  artifact: {res.get('artifact')}")
            a = par["anchors"]
            print(f"truth-v2-parallel: hornet={par['hornet']['status']} "
                  f"v2={par['v2']['status']} 锚回归="
                  f"{a['n_total'] - a['n_fail']}/{a['n_total']}"
                  f"(引擎判定门同轮单跑两卷共用;对照只观测不持门)")
            print(f"  artifact: {par.get('artifact')}")
            print(f"truth-v2-swap: 触发条件"
                  f"{'满足' if swap['trigger_met'] else '不满足'}"
                  f"({swap['rounds_seen']} 轮锚回归在案;人裁执行, "
                  f"判定不触发自动动作)")
            print(f"  artifact: {swap.get('artifact')}")
        return
    if cfg.positive_recall:
        # 阳性锚召回腿(#350): 只测量不持门 —— 无阈值、不进回归族、
        # 月轮 rc 不受它影响(score 轨;观测腿律, truth-v2-readout 同形)。
        # 工件恒落 model/positive-recall-<ts>.json(run_readout 读最新
        # 件嵌月报「召回(阳性锚)」节, 件先于月报落盘同律);清单坏件
        # 照炸 = 操作失败族(不装假零)。quality-contract 的
        # recall-positive-anchors 行(subprocess oracle)是本腿的月轮
        # 唯一载体——LEG_ORDER 里 quality-contract 先于 readout。
        from .positive_recall import run_positive_recall
        # report_dir() call-time 解析(truth-v2-readout 同律;REPORT_DIR
        # 常量 import 期冻结, 测试 monkeypatch env 后常量不跟);DB 装载
        # 由 main 的无条件 load_db 前置(上方 --json 前置失败也走信封)
        rd = report_dir()
        res = run_positive_recall(
            registry, out_dir=rd,
            rir_dir=(Path(cfg.rir_dir) if cfg.rir_dir else None))
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False, indent=1))
        else:
            cp = res["cp95"]
            rate_s = ("N/A" if res["rate"] is None
                      else f"{res['rate'] * 100:.1f}%")
            # n_measured=0(全部锚被 rir 闸过滤)→ clopper_pearson 返回
            # (None, None),CP95 无读数显形 N/A(渲染面 positive_recall
            # .py 同态同律,评审必改 1)
            cp_s = ("N/A" if res["n_measured"] == 0
                    else f"[{cp['lo']:.4f}, {cp['hi']:.4f}]")
            print(f"positive-recall: 清单 v{res['anchors']['version']}"
                  f"({res['anchors']['status']}) 命中 {res['hits']}/"
                  f"{res['n_measured']}(测;清单 {res['n_total']}), "
                  f"rate={rate_s} "
                  f"CP95 {cp_s} "
                  f"漏报 {len(res['missed'])} "
                  f"rir过滤 {res['rir']['n_filtered']}(只测量不持门)")
            print(f"  artifact: {res.get('artifact')}")
        return
    if cfg.dsem:
        from ipdb._merge import SOURCE_RELIABILITY
        from .dsem_cli import run_dsem_report
        corpus = _load_corpus()
        origin = origin_map(registry.sources, corpus.all_ips())
        res = run_dsem_report(registry.lookup, corpus,
                              declared_r=dict(SOURCE_RELIABILITY),
                              out_dir=REPORT_DIR, origin=origin)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False, indent=1))
        else:
            ff = res["fair_fight"]
            print("DS-EM fair fight (advisory; pi-hat = truth-rate, "
                  "theta = corroboration — never accuracy):")
            print(f"market:   {ff['market_t3']}")
            print(f"declared: {ff['declared_t3']}")
            print(f"pi-hat:   {ff['pihat_t3']}  "
                  f"(beats declared: {ff['pihat_beats_declared']})")
        return
    if cfg.readout:
        # --keysets-dir 透传(#1674 PR-C,design §3 步 5): 旧面补跑把
        # 键集指到对照期独立目录,长记忆列表按目录推,新旧面快照不混
        # 同一目录(混了 = 两种口径叠在一起);不传 = 缺省共享根,行为逐字不变。
        md_path, items, res = run_readout(registry, REPORT_DIR,
                                          assets_dir=cfg.assets_dir,
                                          keysets_dir=(Path(cfg.keysets_dir)
                                                       if cfg.keysets_dir
                                                       else None),
                                          not_before=cfg.not_before)
        print(f"readout: {len(items)} action items, "
              f"degraded={'yes' if res['degraded'] else 'no'}")
        print(f"  report: {md_path}")
        return
    # ── 矩阵现状扫描(Task 2, ADR 0003)──────────────────────
    if cfg.matrix_scan:
        # --assets-dir 缺省同 run_readout(四层资产根, 跨 env 共享);只读
        # (lookup + 资产 + matrix.json)stdout 报告不落盘(stix 黑盒最小面
        # 同纪律);退出码 0/1/2 = 干净/有 pending/有 violation 或坏输入
        # 信封(--exclusive 先例, violation 优先);四层全 NO-LAYER 空扫 =
        # 退 3(#1497, violation 0 不是读数), 显式 --allow-empty 放行回
        # 三桶契约。不写文件 → 无目录隔离面, eval_env 只进报告头
        # (call-time fail-loud 同族)。
        from .matrix_scan import render_md, run_matrix_scan
        assets_root = (Path(cfg.assets_dir) if cfg.assets_dir
                       else _ASSETS_ROOT_DEFAULT)
        try:
            res = run_matrix_scan(registry.lookup, assets_root, seed=cfg.seed,
                                  allow_empty=cfg.allow_empty)
        except (ValueError, OSError) as e:
            # 坏输入族:matrix.json 缺失/坏 JSON(load_matrix →
            # FileNotFoundError/JSONDecodeError)+ 层资产损坏 → §5.2 要
            # 信封不裸栈(--exclusive 先例, 终审 M-1)。rc 2 与 violation
            # 同码但信封可辨成因;pending=1 语义保持无歧义。
            if cfg.json:
                _json_error("matrix_scan_failed", str(e),
                            "核对 --assets-dir 与 matrix.json 存在/合法",
                            rc=2)
            print(str(e), file=sys.stderr)
            sys.exit(2)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False, indent=1, default=str))
        else:
            print(render_md(res))
        sys.exit(res["exit_code"])
    # ── T9 gate 族子命令(spec §3.1/§3.2; 镜像前置 S7)────────────
    if cfg.gate is not None:
        # 接入关 CLI: ensure_gate_mirror(S7: 跑前镜像对齐, 失配拒跑
        # fail-closed)→ 测量对齐校验(终审 Issue-1: registry 数据目录与镜像
        # epoch 逐源比对, 失配拒跑 —— 镜像对齐了、测的却是本地 dev 数据
        # = S7 虚假保证)→ run_gate(双口径+triggers 节已在报告内, T4/T6)→
        # 报告路径回显。退出码契约: 镜像失配(gate_mirror_misaligned)/同步
        # 失败(gate_mirror_sync_failed, rsync/ssh 族)/测量数据目录漂移
        # (measurement_misaligned)/候选文件名不被 preserve 覆盖
        # (gate_candidate_filename_uncovered, filename≠name 老源, r2 P1)
        # → rc=3(与通用 rc=1 区分 —— 运维一眼认「对齐未过, gate 根本没跑」);
        # env 错位/未知源 → rc=1;其余内部异常
        # 不吞(裸栈可查, 证据链完整)。
        from .gate import run_gate
        from .gate_mirror import (GateMirrorMisalignedError,
                                  check_measurement_alignment,
                                  ensure_gate_mirror)
        from .gate import GateKeysetUnavailable
        # 评估禁用源拒跑(先于镜像前置,便宜失败):gate 会对候选做
        # 双口径评估且消融 finally 会 re-enable —— 恒禁用红线不允许。
        if cfg.gate in excluded:
            _gate_cli_fail(
                1, "eval_excluded_source",
                f"{cfg.gate} is eval-excluded — 恒禁用源不走接入关评估",
                "评估禁用源不进 θ/消融/verdict(spec 2026-11-02 §3)",
                cfg.json)
        try:
            with _gate_env():
                # review-loop r2 P1: preserve(--exclude=<name> / <name>.*)
                # 只覆盖 filename==<name> 或 <name>.* house style 源; 老源
                # 文件名≠源名(如 spamhaus → spamhaus_drop.txt)时 exclude 不
                # 匹配 → 前置 sync 会静默回滚镜像内候选再比对(r1 P0 同款
                # 签名), gate 变成拿生产数据当候选全绿 —— fail-closed 先于
                # 任何 rsync 拒跑; 未知源不走此口(维持 run_gate 既有出口)。
                cand = next((s for s in registry.sources
                             if s.name == cfg.gate), None)
                if cand is not None:
                    fname = Path(getattr(cand, "_path", "")).name
                    if fname != cfg.gate and not fname.startswith(
                            f"{cfg.gate}."):
                        _gate_cli_fail(
                            3, "gate_candidate_filename_uncovered",
                            f"S7 fail-closed: gate 拒跑 —— 候选 {cfg.gate} "
                            f"raw 文件名 {fname!r} 不被 gate preserve 覆盖"
                            "(仅支持 filename==<name> 或 <name>.* house "
                            "style 源)",
                            "老命名源不支持镜像流, 人工接入裁决(扩展 "
                            "preserve 语义属 scope 决策)", cfg.json)
                try:
                    # 镜像参数从 env/常量读(见 gate_prod_host/gate_mirror_dir
                    # 出处注释; 不发明新配置面)。preserve=候选 → sync
                    # --exclude 豁免候选文件, 物化产物跨 sync 存活(r1 P0:
                    # 否则前置 sync 会删掉镜像内刚物化的候选)。
                    mirror = ensure_gate_mirror(gate_prod_host(),
                                                gate_mirror_dir(),
                                                preserve=cfg.gate)
                except GateMirrorMisalignedError as e:
                    _gate_cli_fail(3, "gate_mirror_misaligned",
                                   f"S7 fail-closed: gate 拒跑 —— {e}",
                                   "重跑本命令重试 rsync, 或人工比对生产/镜像 .ptr",
                                   cfg.json)
                except RuntimeError as e:
                    # rsync/ssh 失败族与 epoch 失配拆信封码(同名会误导排障;
                    # rc 同为 3, review-loop r1 P2)
                    _gate_cli_fail(3, "gate_mirror_sync_failed",
                                   f"S7 fail-closed: gate 拒跑 —— {e}",
                                   "检查 ssh/rsync 可达性后重跑本命令(网络/主机)",
                                   cfg.json)
                # S7 测量对齐(终审 Issue-1): registry 数据目录漂移(未设
                # IP_RADAR_DATA_DIR → 缺省读本地 dev backend/data)时 S7 对
                # 测量真值零约束 → fail-closed 拒跑; candidate 自身豁免
                # (check_measurement_alignment 口径, 其新 ptr 只在物化侧)。
                m_align = check_measurement_alignment(
                    registry_data_dir(), mirror["mirror_epochs"], cfg.gate)
                if not m_align["aligned"]:
                    _gate_cli_fail(3, "measurement_misaligned",
                                   f"S7 fail-closed: 测量数据目录与镜像 epoch "
                                   f"不对齐 —— {m_align['detail']}",
                                   f"设 IP_RADAR_DATA_DIR={gate_mirror_dir()} "
                                   "或先物化进镜像工作副本",
                                   cfg.json)
                res = run_gate(cfg.gate, registry, report_dir(),
                               run_seed=cfg.run_seed,
                               assets_dir=cfg.assets_dir)
        except ValueError as e:
            _gate_cli_fail(1, "bad_request", str(e),
                           "gate 族命令须 IP_RADAR_EVAL_ENV=gate 或未设(S37); "
                           "源名查 GET /api/sources", cfg.json)
        except GateKeysetUnavailable as e:
            # review-1758 P2-1:键集拒跑走既有 gate 拒跑约定 —— rc=3 +
            # --json 信封(与镜像失配族同档;裸 SystemExit(2) 已废)。
            _gate_cli_fail(3, "gate_keyset_unavailable",
                           f"S7 fail-closed: gate 拒跑 —— {e}",
                           "候选原始件缺失/不可读:重物化进镜像后重跑",
                           cfg.json)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False, indent=1, default=str))
        else:
            n_rev = len(res["triggers"]["mandatory_review"])
            print(f"gate: {cfg.gate} "
                  f"verdict={res['candidate_stratum']['verdict']['state']} "
                  f"(强制人裁旗标 {n_rev} 条, 详见报告)")
            print(f"  report: {res['report']['md']}")
        return
    if cfg.canary:
        # 季度 canary CLI(S10): run_canary → 报告;all_match=False →
        # rc=1(腐化告警须可见)但报告照写(run_canary 恒落盘, 证据不灭)。
        from .canary import run_canary
        try:
            with _gate_env():
                res = run_canary(registry, report_dir())
        except ValueError as e:
            _gate_cli_fail(1, "bad_request", str(e),
                           "canary 须 IP_RADAR_EVAL_ENV=gate 或未设(S37)",
                           cfg.json)
        if cfg.json:
            print(json.dumps(res, ensure_ascii=False, indent=1))
        else:
            ok = sum(1 for c in res["cases"] if c["matched"])
            print(f"canary: all_match={res['all_match']} "
                  f"({ok}/{len(res['cases'])} 判例复现)")
            for a in res["alarms"]:
                print(f"  {a}")
            print(f"  report: {res['report']['md']}")
        sys.exit(0 if res["all_match"] else 1)
    if cfg.sentinel is not None:
        # 评估禁用源拒跑(先于探针):禁用态下哨兵 lookup 读不到本源证据,
        # 读数恒假阴性 —— 不出误导读数,直接拒。
        if cfg.sentinel in excluded:
            msg = (f"{cfg.sentinel} is eval-excluded — evaluation is "
                   f"permanently disabled for this source "
                   f"(spec 2026-11-02 §3)")
            if cfg.json:
                _json_error("eval_excluded_source", msg,
                            "评估禁用源不进评估面;查询面验证走 #273 验收脚本")
            print(f"拒绝: {msg}", file=sys.stderr)
            sys.exit(1)
        # 生效性哨兵 CLI(Q18 §3.2; materialize_source.sh 2/3 透传本 rc):
        #   pass=True → rc 0;pass=False → rc 1(探针失配或 fail-closed 通道
        #   NO-MEMBERS/UNKNOWN-CATEGORY/NO-ASSET-AXIS);pass=None(N/A,
        #   geo_asn 标量轴=非目标 spec §9/S13)→ rc 0 + N/A 说明行 ——
        #   N/A≠失败, 物化流程继续进 gate 提示分支;键集口径 coverage_check
        #   由本 CLI 分派(T2 消费面约定), 信息行不改 rc。
        # run_seed 纪律照 T2: --run-seed 显式传则可复现, 缺省 =
        # stable_seed(名派生, 进程无关稳定)——这只对 IP 哨兵分支成立;
        # 键通道(只键源与混合带域名 / 网址 / 哈希的源的查询对象腿)缺省是固定值
        # 20261018。混合带域名 / 网址 / 哈希的源(#1057)显式传 --run-seed 时两腿同用 S,
        # 整次哨兵抽样可复现。哨兵不落报告 → 不钉 env。
        from .keysets import _source_ips
        from .sentinel import coverage_check, key_sentinel_probe, sentinel_probe
        src = next((s for s in registry.sources
                    if s.name == cfg.sentinel), None)
        if src is None:
            if cfg.json:
                _json_error("source_not_found",
                            f"no source named {cfg.sentinel!r}",
                            "GET /api/sources 或查 backend/ipdb/_sources/ 确认源名")
            build_parser().error(f"no source named {cfg.sentinel!r}")
        key_seed = (cfg.run_seed if cfg.run_seed is not None else 20261018)
        key_r = None
        if getattr(src, "ip_rows", True) is False:
            # 只键源(#1069 前置,#1071)走键探针:IP 哨兵从原始文件抽 IP 回查,
            # 对这类源恒 not-accused(它根本没有 IP 行),改从 harvest_keys
            # 抽规范键回查 lookup_key(「本源自己以指控判定作证」同判)。
            # rc 契约不变(pass=False → 1,与下方同一出口行);缺省 seed
            # 固定 20261018(探针可复算;--run-seed 显式传则覆盖)。
            r = key_sentinel_probe(src, registry.lookup_key, seed=key_seed)
            cov = None
        else:
            r = sentinel_probe(src, registry.lookup, seed=cfg.run_seed)
            # #1674 T6 PR-B(design §2②): 键集取不到时 coverage 走
            # covered=None(空分母不冒充 0),原因进信息行/json reason 键。
            cov_errs: list[str] = []
            cov = (coverage_check(src, _source_ips(src, errors=cov_errs))
                   if r["pass"] is None else None)
            if cov is not None and cov_errs:
                cov["reason"] = "; ".join(cov_errs)
            if getattr(src, "has_keys", False):
                # 混合带域名 / 网址 / 哈希的源(#1057): IP 腿之外再跑查询对象腿 —— 即使
                # IP 腿失败也跑完, 一次性给出全部诊断, 不遮蔽另一条腿。
                # 两腿签名与返回键都不改, 组合在 combine_sentinel_results。
                key_r = key_sentinel_probe(src, registry.lookup_key,
                                           seed=key_seed)
                r = combine_sentinel_results(r, key_r)
        if cfg.json:
            out = dict(r)
            out["coverage_check"] = cov
            print(json.dumps(out, ensure_ascii=False, indent=1))
        else:
            ok = "—" if r["ok"] is None else f"{r['ok']}/{r['n']}"
            print(f"sentinel: {r['source']} channel={r['channel']} "
                  f"pass={r['pass']} status={r['status']} "
                  f"({ok}, seed={r['seed']})")
            if r.get("reason"):
                prefix = "N/A: " if r["pass"] is None else ""
                print(f"  {prefix}{r['reason']}")
            for pr in r["probes"]:
                if pr["expected"] != pr["actual"]:
                    member = pr.get("ip") or pr.get("key")   # 键探针成员是规范键
                    print(f"  FAIL {member}: expected {pr['expected']}, "
                          f"actual {pr['actual']}")
            if key_r is not None:
                # 混合带域名 / 网址 / 哈希的源(#1057): 查询对象腿摘要 + 未命中条目逐条列出,
                # 绝不静默跳过(本源非指控 / 他源回声都算未命中)。
                print(f"  sentinel-keys: {key_r['source']} "
                      f"channel={key_r['channel']} "
                      f"pass={key_r['pass']} status={key_r['status']} "
                      f"({key_r['ok']}/{key_r['n']}, seed={key_r['seed']})")
                if key_r.get("reason"):
                    print(f"    {key_r['reason']}")
                for pr in key_r["probes"]:
                    if pr["expected"] != pr["actual"]:
                        print(f"    FAIL {pr['key']}: expected {pr['expected']}, "
                              f"actual {pr['actual']}")
            if cov is not None:
                c = "—" if cov["covered"] is None else f"{cov['covered']:.2%}"
                print(f"  coverage_check(键集口径, 信息行不改 rc): "
                      f"covered={c} (n={cov['n']}, hits={cov['hits']})")
                if cov.get("reason"):
                    print(f"    coverage_check: 键集取不到 — {cov['reason']}")
        sys.exit(0 if r["pass"] is not False else 1)
    if cfg.all:
        # 源清单含禁用行(验收 §6-5;真注册表 sources 已剥离,禁用行从
        # 禁用面补;替身形状禁用源内联 .sources,faces 归一)
        _evaluable, _excluded_srcs, _private_srcs = _eval_source_faces(registry)
        if cfg.json:
            results = []
            for s in _evaluable:
                try:
                    _, js, _ = run_for_source(s.name, registry=registry,
                                              run_seed=cfg.run_seed)   # #1422:透传,原被静默忽略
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
            return
        for s in _evaluable:
            _, js, v = run_for_source(s.name, registry=registry,
                                      run_seed=cfg.run_seed)   # #1422:透传,原被静默忽略
            print(f"{s.name:<20} {v.state}")
            _print_sampling_skip(js, source_name=s.name)   # #747:有跳过才占一行
        for s in _excluded_srcs:
            print(f"{s.name:<20} eval-excluded(评估面恒禁用)")
        for s in _private_srcs:
            print(f"{s.name:<20} private(私源/数据目录源,评估基准跳过)")
        return
    if not cfg.source:
        if cfg.json:
            _json_error("bad_request", "source required (or pass --all / --rebuild)",
                        "用法:python -m ipdb._eval <source> [--all|--rebuild] --json")
        build_parser().error("source required (or pass --all / --rebuild)")
    if cfg.json:
        if next((s for s in registry.sources if s.name == cfg.source), None) is None:
            _json_error("source_not_found", f"no source named {cfg.source!r}",
                        "GET /api/sources 或查 backend/ipdb/_sources/ 确认源名")
        try:
            # #757 修批:--run-seed 此前只在 gate/sentinel 路生效,单源入口
            # 静默丢弃(每次 randbits(64))—— 同数据重跑对拍没动线。补上
            # 透传;不传旗标时行为不变(仍 randbits),--all 腿见 #1422。
            md, js, v = run_for_source(cfg.source, registry=registry,
                                       run_seed=cfg.run_seed)
        except Exception as e:
            _json_error("internal", str(e), _JSON_HINT)
        # 复用 write_report 的 render_json 序列化(顶层已含 source/generated_at)
        print(json.dumps(json.loads(Path(js).read_text()), ensure_ascii=False))
        return
    md, js, v = run_for_source(cfg.source, registry=registry,
                               run_seed=cfg.run_seed)   # #757 修批:透传,原被静默丢弃
    print(f"{cfg.source}: {v.state}\n  report: {md}")
    _print_sampling_skip(js)                  # #747:有跳过才占一行


if __name__ == "__main__":
    main()
