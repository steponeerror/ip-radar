"""评测 CLI 的旗标面单一真源(#726):build_parser() + EvalConfig + load_config。

为什么收出来:__main__.main() 约 968 行里 126 行 argparse 构建 + 121 处
args.* 读取无法 import、无法对拍;本模块让「评测配置」变成一个能 import、
能对拍的纯函数面 —— 同一 argv 的解析结果由 tests/eval/test_eval_cli_config.py
的快照合同钉死(缺省不漂),进程外行为零变化(--help 逐字节同)。

形状裁决(#726 设计稿 §2,勿改):字段名 = argparse dest 逐字(含 `json`
这个不顺眼的名字,改名会迫使等价测试加映射表);类型 = argparse 原生输出,
路径字段保持 str 不转 Path(转了会吃掉「没传(None)」与「传空串("")」的
区别,且 run_gate(assets_dir=...) 以 str 收参);缺省值只住在 parser 里,
dataclass 字段无缺省 —— EvalConfig(**vars(ns)) 多/少一个参数当场
TypeError,等价测试第一层天然红;frozen = handler 里顺手改配置是报错。
单向依赖:cli_config → exclusive(DEFAULT_SEED 常量,不抄数字);本模块
不 import __main__ 的任何东西。
"""
import argparse
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from .exclusive import DEFAULT_SEED, SAMPLE_N


def build_parser() -> argparse.ArgumentParser:  # #726:自 __main__ 纯移动,旗标面唯一构建点
    p = argparse.ArgumentParser(prog="python -m ipdb._eval")
    p.add_argument("source", nargs="?", help="source name to evaluate")
    p.add_argument("--rebuild", action="store_true", help="rebuild frozen benchmark corpus")
    p.add_argument("--all", action="store_true", help="evaluate every source (no ranking in v1)")
    p.add_argument("--model", action="store_true",
                   help="corroboration-contrast model over all sources + acceptance suite")
    p.add_argument("--audit", action="store_true",
                   help="lineage audit over persisted model history (advisory, B1)")
    p.add_argument("--keysets-dir", default=None, metavar="DIR",
                   help="#569:全量键集快照目录(缺省 = <报告根>/keysets-"
                        "full);无有效快照时审计不报错,只出语料对照读数")
    p.add_argument("--anchors", action="store_true",
                   help="known-answer anchor set regression gate (spec §5.2)")
    p.add_argument("--anchor-sweep", action="store_true",
                   help="ops 轮锚巡检件(#182):逐锚详查 verdict/confidence/"
                        "accusers 读数,失败=finding 不持门(rc 恒 0;判定门腿"
                        "=--anchors 月轮 rc 1,双轨分立 ADR 0008 决策2)")
    p.add_argument("--agg-share", action="store_true",
                   help="印证对聚合器占比披露(spec #180 Q4;issue #183):"
                        "只测量不持门,落 model/agg-share-<ts>.json")
    p.add_argument("--sinkhole-probe", action="store_true",
                   help="sinkhole 污染探针(ADR 0013/#233):指控源命中"
                        "MISP sinkholes 语料(203 项 eval-only)记污染分"
                        "不记恶意分;只测量不持门,落 model/sinkhole-"
                        "probe-<ts>.json")
    p.add_argument("--anchor-readouts", action="store_true",
                   help="锚读数族双读数(#233 交付块3,ADR 0013):干净锚"
                        "误报率(census+CP95)+扫描锚召回(scanner_ranges "
                        "leave-out,段成员稳定采样);只测量不持门,落 "
                        "model/anchor-fp-<ts>.json + scanner-recall-<ts>.json")
    p.add_argument("--truth-v2-readout", action="store_true",
                   help="真值语料 v2 读数腿(ADR 0017 §4 §5/#261 T2+T3):"
                        "①附录读数——对出版 v2 语料逐成员查池, 试算 θ̂ 与"
                        "独有指控核查, 落 model/truth-v2-readout-<ts>.json, "
                        "月报 readout 腿读最新件嵌附录节;②并排对照——同轮"
                        "对 Hornet 现行卷与 v2 卷各实算 θ̂/k 记分+33 锚回归"
                        "(#262), 落 model/truth-v2-parallel-<ts>.json;③换卷"
                        "触发判定——逐轮锚回归工件判连续两轮全绿(人裁执行"
                        "不自动换), 落 model/truth-v2-swap-<ts>.json。全部只"
                        "观测不持门(缺件/哨兵态 rc 恒 0 渲染 N/A, 工件照写)")
    p.add_argument("--positive-recall", action="store_true",
                   help="阳性锚召回读数(#350, ADR 0013 v0 纪律): 对 30 条"
                        "蜜罐真值层正例锚逐条查评估面, 判据 = 至少 1 个"
                        "非蜜罐源指控(k_all/k_nonhoneypot 双口径), 逐源"
                        "命中 + Clopper-Pearson 95%% 精确界 + rir 重分配闸"  # %%: argparse %-格式化转义(#789;渲染回 95%)
                        "(复用 truth_v2 的 rir 闸,三闸之二), 落 model/positive-recall-"
                        "<ts>.json, 月报 readout 腿读最新件嵌「召回(阳性锚)」"
                        "节;只测量不持门——不进 ANCHORS 判定门/ops 锚镜像"
                        "/健康轮锚巡检, 月轮 rc 不受它影响")
    p.add_argument("--dsem", action="store_true",
                   help="DS-EM fair fight: market vs declared vs pi-hat T3 (advisory)")
    p.add_argument("--temporal", action="store_true",
                   help="λ_s prequential confirmation rate over model history (W1)")
    p.add_argument("--consensus-share", action="store_true",
                   help="源可靠度试算:合并成组后在多票章上跑 Dawid-Skene 式 EM,"
                        "落 model/consensus-share-<ts>.json + .md;只测量不持门")
    p.add_argument("--truth-v2", action="store_true",
                   help="真值语料 v2 构建器(ADR 0017/#260 T1): 周快照 CSV"
                        "→ 90 天滚动窗→清洗链→组件闸→版本化双 pin 资产;"
                        "纯文件零网络, 产物落 report_dir/truth-v2/<version>/;"
                        "全部组件不过闸→哨兵 status.json 不 raise;published/"
                        "哨兵两态均落 model/truth-v2-build-<ts>.json 摘要件"
                        "(月轮报告族写者, #262 T3 接线)")
    p.add_argument("--truth-v2-component", action="append", default=None,
                   metavar="NAME=DIR",
                   help="真值组件(可重复): smallbox=<周快照目录>; honyport "
                        "CSV 已落地同名机制并入(#265, ADR 0017 §2)")
    p.add_argument("--ops-allowlist", default=None, metavar="PATH",
                   help="自家运维源白名单(一行一个 v4; ADR 0017 §8);"
                        "缺省 = 无白名单")
    p.add_argument("--scanner-csv", default=None, metavar="PATH",
                   help="scanner_ranges.csv 路径(缺省 <data_dir>/"
                        "scanner_ranges.csv; 缺件 raise 不静默缩水)")
    p.add_argument("--rir-dir", default=None, metavar="DIR",
                   help="rir_delegated 数据面目录(缺省 <data_dir>/"
                        "rir_delegated; 滚动 cutoff 用, ADR 0017 §6)")
    p.add_argument("--demand", action="store_true",
                   help="答案率探针:双队列(全部源语料+随机可路由)per-field "
                        "answer-rate(罗盘批 2026-10-10,discover Step 1 四输入之一)")
    p.add_argument("--readout", action="store_true",
                   help="月轮四层读数管线(§4.2/S26): 三件套资产构建+四层"
                        "读数+行动区块+月报 monthly-*.md")
    p.add_argument("--not-before", type=int, default=None, metavar="EPOCH_S",
                   help="只认这个时刻(epoch 秒)之后新写的域名 / 网址 / 文件哈希的证据产物;月轮"
                        "传本轮起点,手工跑不带则取最新一组。仅 --readout "
                        "时生效,别的动作带着它不报错也不理会")
    p.add_argument("--assets-dir", default=None,
                   help="语料资产根目录(默认 <repo>/backend/data/eval/assets, "
                        "跨 env 共享; truth 层由 ops 侧经三闸产出)")
    p.add_argument("--gate", metavar="SOURCE",
                   help="接入关(spec §3.1): S7 镜像对齐后跑双口径报告, "
                        "EVAL_ENV=gate 强制; 报告必附 PR")
    p.add_argument("--canary", action="store_true",
                   help="季度 canary(S10): 冻结判例复跑, all_match=False → "
                        "rc=1(腐化告警可见)但报告照写")
    p.add_argument("--sentinel", metavar="SOURCE",
                   help="生效性哨兵(Q18 §3.2): pass=True→rc 0, False→rc 1, "
                        "N/A(geo_asn)→rc 0+说明行; materialize_source.sh 消费")
    p.add_argument("--exclusive", metavar="FEED_FILE",
                   help="候选 feed 实测独占率探针(2026-10-18 两起翻案探针产品化): "
                        "阳性对照闸(binarydefense 前 20 bare IP 池命中 ≥18,否则 "
                        "exit 2)→ 全量优先(doc/SOURCE-ADMISSION.md §1.7):候选 ≤2401 键全量"
                        "逐点查池,超过才稳定 seed 抽 2401(95%% 置信误差 ≤ ±2 点的最坏情况"
                        "样本数;候选远超 2401 时可 --sample-n 0 强制全量逐点,"
                        "#1905 评审 P1-1);独占 = 池内无任何"
                        "指控 detail。只读装载(不动数据面)")
    p.add_argument("--keyed-overlap", metavar="FEED_FILE",
                   help="候选文件的条目重合探针(#1012):认出域名/网址/哈希,按类型对照闸+"
                        "全量优先实测(§1.7,#1886)与带域名 / 网址 / 哈希的源池的重合与独占"
                        "(只读证据索引,不跑融合,"
                        "IP 归 --exclusive)。只报数不设线,不写文件。默认排除候选自身"
                        "(已物化进池时会把自身算成覆盖方,#1449 判例);"
                        "--include-self 保留旧行为(#1539)。命名约定:候选文件词干须"
                        "等于源名,否则排除不生效(漏认时输出有提示行;派生面文件用"
                        " --self-source 点名,#1539 评审)")
    p.add_argument("--include-self", action="store_true",
                   help="不排除候选自身(#1539):保留候选已物化进池时的旧行为")
    p.add_argument("--self-source", action="append", metavar="NAME", default=None,
                   help="显式点名要排除的源名(#1539 评审):候选文件词干≠源名时"
                        "(如派生面 feed-domains.txt ↔ 源 feed),按文件名认不出,"
                        "用本旗标点名;可重复传多个")
    p.add_argument("--keyed-scorecard", action="store_true",
                   help="域名 / 网址 / 文件哈希的证据记分卡(#1012):对池内带域名 / 网址 / 哈希的源按源×类型出重合/独占/"
                        "时效/良性清单命中读数(只读证据索引,不跑融合,不写文件,"
                        "不设线)")
    p.add_argument("--keyed-ablation", action="store_true",
                   help="去掉某来源后的条目对比(#1401/E2):每个带域名 / 网址 / 哈希的源关一次,看池子"
                        "少了多少指控、多少印证靠它(语料=每格被指控的条目抽样"
                        "300+多源共有的条目;只报数不设线,不写文件)")
    p.add_argument("--keyed-verdict-readout", action="store_true",
                   help="人工核对读数(#1030 E4a):读 key_verdicts.jsonl 按"
                        "源×类型出格读数(只读裁决文件,不碰证据索引、不跑"
                        "融合、不抓任何链接;文件空/缺 → 全部格「等人工核对」)")
    p.add_argument("--keyed-verdict-file", default=None, metavar="PATH",
                   help="裁决文件路径覆盖(缺省=包内 key_verdicts.jsonl;"
                        "测试/夹具面)")
    p.add_argument("--asof", type=int, default=None,
                   help="记分卡计算首见天数用的时钟,epoch 秒;缺省取启动时刻;"
                        "--keyed-ablation 也拿它当本轮按条目查询时刻(时钟锚;"
                        "同数据同 asof 两遍逐字节相同)")
    p.add_argument("--matrix-scan", action="store_true",
                   help="语义契约矩阵现状扫描(ADR 0003 Task 2): 四层取样→"
                        "逐通道显形观测→matrix.json 裁决 diff 三桶;退出码 "
                        "0/1/2 = 干净/有 pending/有 violation;3 = 空扫"
                        "(四层全 NO-LAYER,无读数,见 --allow-empty);"
                        "只读不落盘")
    p.add_argument("--allow-empty", action="store_true",
                   help="--matrix-scan 空扫放行(#1497): 四层全 NO-LAYER 时"
                        "缺省打告警并退 3(violation 0 不是读数, #1483 判例);"
                        "显式给本旗标才退回 0/1/2 三桶契约")
    p.add_argument("--quality-contract", action="store_true",
                   help="质量要求表 runner(ADR 0021/#349):读包内 "
                        "quality_contract.json 逐腿执行现有质量读数"
                        "(腿=subprocess 旧子命令或函数引用,行为不改),"
                        "产质量报告 JSON+md 落 model/quality-report-"
                        "<ts>.*;无 oracle 维度显形「无读数」不静默省略;"
                        "坏腿留痕 failures 面不炸整单;rc 0=报告产出"
                        "(编排面不持门)/2=契约表不合法")
    p.add_argument("--contract-path", default=None, metavar="PATH",
                   help="契约表路径覆盖(缺省=包内 quality_contract.json;"
                        "测试/巡检面)")
    p.add_argument("--contract-param", action="append", default=None,
                   metavar="K=V",
                   help="oracle argv 占位符绑定(可重复,如 FEED_FILE=/tmp/"
                        "feed.txt;内置缺省 DATA_DIR/MANIFEST;未绑定占位"
                        "符 → 该腿无读数,不虚构)")
    p.add_argument("--sample-n", type=int, default=SAMPLE_N,
                   help="--exclusive 抽样帽(默认 2401 = 95%% ±2 点最坏情况样本数;"
                        "0 = 全量逐点查池,候选远超 2401 时按 §1.7 第 1 条"
                        "拿全量数,#1905 评审 P1-1)")
    p.add_argument("--seed", type=int, default=DEFAULT_SEED,
                   help="--exclusive/--matrix-scan 采样 seed(默认 20261018 = "
                        "翻案探针同口径;同 seed 逐字节可复现)")
    p.add_argument("--run-seed", type=int, default=None,
                   help="run 级 seed(T2 纪律: 显式传则可复现; 缺省 = "
                        "各入口稳定缺省 —— sentinel 名派生 / gate 随机但落报告;"
                        "--all 同样生效, 不传则每源每轮新随机数)")
    p.add_argument("--json", action="store_true", help="机器可读 JSON 到 stdout")
    p.add_argument("--keyed-verdict-worklist", action="store_true",
                   help="E4b 人工核对抽样(#1404):当月格(源×类型,按设计稿"
                        "§1.5 默认表 --order 可改)从证据索引被指控的条目里随机抽"
                        "30 条,从原始文件找出处链接,写待核清单 JSON"
                        "(只读证据索引与原始文件,零网络调用;清单不入仓)")
    p.add_argument("--batch", default=None, metavar="YYYY-MM",
                   help="--keyed-verdict-worklist 必填:批次号即月份,同月重跑"
                        "同一批条目(种子 = key-verdict|批次|源|类型)")
    p.add_argument("--order", default=None, metavar="SOURCE:KIND,...",
                   help="格的先后顺序覆盖(缺省 = 设计稿 §1.5 默认表)")
    p.add_argument("--out", default=None, metavar="DIR",
                   help="清单落点目录覆盖(缺省 = 评估报告根 report_dir())")
    return p


@dataclass(frozen=True)
class EvalConfig:
    """评测命令的解析结果(41 字段,顺序 = parser 声明顺序,名字 = dest)。"""

    source: str | None                    # 位置参数
    rebuild: bool
    all: bool
    model: bool
    audit: bool
    keysets_dir: str | None
    anchors: bool
    anchor_sweep: bool
    agg_share: bool
    sinkhole_probe: bool
    anchor_readouts: bool
    truth_v2_readout: bool
    positive_recall: bool
    dsem: bool
    temporal: bool
    consensus_share: bool
    truth_v2: bool
    truth_v2_component: list[str] | None  # --truth-v2-component 可重复;原始 NAME=DIR 串
    ops_allowlist: str | None
    scanner_csv: str | None
    rir_dir: str | None
    demand: bool
    readout: bool
    not_before: int | None               # --not-before(epoch 秒;#1416 E3 域名 / 网址 / 文件哈希的证据本轮锚)
    assets_dir: str | None
    gate: str | None                      # 带值动作旗标:值既是动作选择又是输入;None = 未选
    canary: bool
    sentinel: str | None
    exclusive: str | None
    keyed_overlap: str | None             # --keyed-overlap(#1012 E0)
    include_self: bool                    # --include-self(#1539:关掉候选自身排除)
    self_source: list[str] | None         # --self-source 显式点名排除的源名(#1539 评审,可重复)
    keyed_scorecard: bool                 # --keyed-scorecard(#1012 E1)
    keyed_ablation: bool                  # --keyed-ablation(#1401 E2)
    keyed_verdict_readout: bool           # --keyed-verdict-readout(#1030 E4a)
    keyed_verdict_file: str | None        # --keyed-verdict-file 路径覆盖
    asof: int | None                      # 记分卡首见天数时钟(epoch 秒;None = 启动时刻)
    matrix_scan: bool
    allow_empty: bool                     # --allow-empty(#1497 空扫放行旗标)
    quality_contract: bool
    contract_path: str | None
    contract_param: list[str] | None      # 可重复 K=V 原始串;拆分与报错信封留在 main if 链(动作级校验,非配置)
    seed: int                             # 缺省 = DEFAULT_SEED(只住 parser)
    sample_n: int                         # --sample-n 抽样帽;0 = 全量(#1905 P1-1)
    run_seed: int | None
    json: bool                            # 名字 = dest(--json);字段名与模块名(import json)分属两个命名空间,本票不改
    keyed_verdict_worklist: bool          # --keyed-verdict-worklist(#1404 E4b)
    batch: str | None                     # --batch(YYYY-MM;E4b 必填)
    order: str | None                     # --order(SOURCE:KIND,... 原始串)
    out: str | None                       # --out(清单落点目录)

    @staticmethod
    def from_namespace(ns: argparse.Namespace) -> "EvalConfig":
        return EvalConfig(**vars(ns))


def load_config(argv: list[str] | None = None) -> EvalConfig:
    """一步入口:parse 与容器构造走同一条路(from_namespace),不可能漂。"""
    argv = list(sys.argv[1:] if argv is None else argv)
    return EvalConfig.from_namespace(build_parser().parse_args(argv))


# ── env 助手(#726 第③笔自 __main__ 原文搬入;__main__ 顶部 re-export)──
# 为什么搬进本文件:评测配置不止 argv,还有 env 两轨(REPORT_DIR 导入期
# 快照 / report_dir() call-time),先收进同一处;统一时机是另一张票,
# 本笔一个字不改函数体。__main__ re-export 后,14 处包内惰性 import 与
# 15 处 monkeypatch(M.REPORT_DIR / M.report_dir)打的仍是 __main__ 的
# 名字,patch 缝与导入期快照时机(REPORT_DIR = report_dir() 随本模块
# 首次 import 执行)一概不变。
# 报告目录(spec 2026-08-28 §5.2):运行时状态区,env 可覆盖;write_report 自带 mkdir
# S37 环境隔离(spec 待办9):REPORT_DIR = base/<env>,env ∈ monthly|gate|dev
# (默认 dev)——rc_history 读的 model/ 历史随目录命名空间天然不跨环境混读;
# 非法 env fail loud:静默回落 dev 会让 dev/gate 读到 monthly 的模型历史。
def eval_env() -> str:
    env = os.environ.get("IP_RADAR_EVAL_ENV", "dev")
    if env not in ("monthly", "gate", "dev"):
        raise ValueError(
            f"IP_RADAR_EVAL_ENV must be one of monthly|gate|dev, got {env!r}")
    return env


def report_dir() -> Path:
    """call-time 解析(测试免 reload;月轮脚本经 monthly_eval.sh 注入 env)。

    报告根 = _paths.eval_dir() 单真源(#453):本函数不再自持
    <仓根>/backend/data/eval 第二份缺省 —— 读写同规(读侧 _eval_reader
    同根并看根/monthly/dev),容器里由镜像 ENV IP_RADAR_EVAL_DIR=/app/data/
    eval 把报告根定到数据卷(页面上手动跑的评估落卷上 dev/,重建不丢)。"""
    from .._paths import eval_dir
    return eval_dir() / eval_env()


def registry_data_dir() -> Path:
    """registry 测量数据目录(S7 测量对齐消费, 终审 Issue-1): 取
    _paths.data_dir 单源(#406 折并;原取 ipdb._registry.DATA_DIR 导入期
    落地值, 现改 call-time 解析)—— 不另设第二真源; 测试经 monkeypatch
    本函数注入(模块属性快照免 reload, REPORT_DIR 同款缝)。"""
    from .._paths import data_dir
    return data_dir()


REPORT_DIR = report_dir()
