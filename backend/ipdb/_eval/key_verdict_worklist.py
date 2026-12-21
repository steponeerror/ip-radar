"""E4b 人工核对的抽样与待核清单(#1030 E4b,#1404,2026-12-19)。

设计稿 `docs/reports/2026-12-18-678-eval-keyed-detailed/design.md` §1.5;
任务书 `docs/reports/2026-12-18-678-grill/brief-e4b.md`(评审 P2-6/P2-7/
P2-9 的订正在任务书里,以任务书为准);Q18 已裁(2026-12-19):抽样框 =
这一格在证据索引里被指控的全部键(A 全体随机抽),没有出处的记
「核不了」(`undetermined_reason = no_reference`)不算恶意,另报可核率;
允许核对人用出处以外的办法判,逐条记 `basis`(含 `own_lookup`);
**评估代码本身永远不抓任何链接** —— 本模块零网络调用(验收门:测试里
把 socket 换成会炸的假件照常绿)。

格 = 源 × 类型,每月一格,一轮 17 格 = 17 个月轮完一遍(评审 P2-9:
不够 30 条的两格全取、读数标 n<30)。先后顺序按设计稿 §1.5 默认表
(先做出处齐全、能核得动的格),`--order "源:类型,..."` 可改。

出处列五个源一张小表在本模块(任务书明令:不往源类加方法):
- threatfox:原始文件第 12 列 `reference`(索引证据里没有;镜像实测表头
  `...,"is_compromised","reference","tags",...`,reference = 下标 11)。
  生产不解析这一列,故本模块自带一遍 CSV 读法(列映射与归一函数直接
  用源类的 `skip_lines` / `_DOMAIN_NORMS` / `_HASH_ALGOS` 与
  `_keys.normalize_hash`,不抄第二份列名)。空、`none`、纯文字不算链接
  (is_http_link 判)。
- tweetfeed:第 6 列推文链接(生产的 `_evidence` 已放进 `extra.tweet_url`,
  生成器逐行给);
- urlhaus:第 8 列 `urlhaus_link`(同上,`extra.urlhaus_link`);
- ransomware_live:`extra.source_url`(原始文件是 STIX 包,源代码从
  `external_references` 取,镜像实测 12.0% 行带);
- netapi_domains:`extra.evidence`(行内 evidence 字符串,是不是 http(s)
  链接由 is_http_link 判)。

后四个走 `src.harvest_keys()`(生产的取键函数与归一函数原样跑原始文件,
canonical 与出处天然同行对齐);threatfox 单独一遍 CSV。

E0 那 10 条已由 #1423 经 `backend/scripts/convert_e0_key_verdicts.py`
入仓:`batch = "e0-20261218-seed20261218"`(取样本件 `sampling_batch`)、
`frame = null`(样本件无此字段,不编)、`pilot = true` —— 本模块不拼行。

清单文件名不含 `|`(评审 P2-6):`keyed-verdict-worklist-<YYYY-MM>--<源>--<类型>.json`,
落 `report_dir()`(= `_paths.eval_dir()/<env>`,月轮里是 backend/data/eval;
`--out` 可覆盖),不入仓。
"""
import csv
import json
import re
from pathlib import Path

from .._keys import normalize_hash
from .corpus import stable_seed
from .exclusive import sample_keys
from .keyed_evidence import (
    NoKeyStore,
    collect_pool,
    pool_sources,
)

SAMPLE_N = 30
BATCH_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")

# 第一个月锚:2026-12 轮默认表第 0 格(urlhaus×url,出处 100% 齐全)。
# 起点取 2026-12 而不是工具落地前的 2026-01:工具 2026-12 才落地,
# 按 2026-01 起算会跳过前 11 格,设计稿排第一、最该先核的
# urlhaus×url 要等到 2027-06 才自然轮到(所有者 2026-12-19 裁,#1476)。
# 批次号按年月序数差对 17 取模,早于锚的月份 python 取模仍为正,确定性
# 不受影响。所有者想换顺序用 --order,不改这里。
EPOCH_BATCH_YEAR = 2026
EPOCH_BATCH_MONTH = 12

# 设计稿 §1.5 默认表(出处齐全的格排前)+ 不够 30 的两格全取(镜像
# 2026-12-12 读数:ransomware_live sha1 18、域名 7;评审 P2-9)。
DEFAULT_CELL_ORDER: tuple[tuple[str, str], ...] = (
    ("urlhaus", "url"),
    ("tweetfeed", "domain"),
    ("tweetfeed", "url"),
    ("urlhaus", "domain"),
    ("threatfox", "sha256"),
    ("threatfox", "url"),
    ("netapi_domains", "domain"),
    ("threatfox", "domain"),
    ("ransomware_live", "md5"),
    ("ransomware_live", "sha256"),
    ("ransomware_live", "url"),
    ("tweetfeed", "sha256"),
    ("tweetfeed", "md5"),
    ("threatfox", "md5"),
    ("threatfox", "sha1"),
    ("ransomware_live", "sha1"),      # n<30 全取格
    ("ransomware_live", "domain"),    # n<30 全取格
)

# 出处列小表:四个源的出处已在索引证据 extra 里(生产 _evidence 写入;
# 列对应关系见模块头注释)。threatfox 不在表里,走 _threatfox_raw_refs。
REFERENCE_EXTRA_FIELDS = {
    "tweetfeed": "tweet_url",
    "urlhaus": "urlhaus_link",
    "ransomware_live": "source_url",
    "netapi_domains": "evidence",
}

# 网址条目派生的域名键最多列 3 个链接(设计稿 §1.5 抽样第 3 步)。
DOMAIN_REF_CAP = 3

# 清单头部核对须知(设计稿 §1.5 第 4 步 + 任务书 P2-6 订正;逐字写进
# 每份清单,核对人打开文件第一眼看到)。
NOTICES = (
    "网址条目本身不要在浏览器里打开——可能是活的恶意网址;只打开发布者给出"
    "的出处页面(推文、urlhaus 的网页等)。",
    "核对人 = 所有者或授权代理(ADR 0017 修订 1)。",
    "可以用出处以外的办法判,但逐条记 basis(含 own_lookup)。",
    "授权代理核对时可以用只读脚本抓出处页面(不碰恶意网址本身),逐条记 "
    "basis=own_lookup(Q33,所有者 2026-12-19 裁);评估代码本身照旧不抓"
    "任何链接。",
    "没有出处的条目记 undetermined_reason=no_reference,不算恶意(2026-12-19 "
    "Q18 裁决)。",
    "评估代码本身不抓任何链接:本清单的生成全程无网络调用。",
)

_SCHEMA = "key-verdict-worklist/1"


def is_http_link(value) -> bool:
    """字符串且以 http(s):// 开头才算可打开链接;空、none、纯文字不算。"""
    return isinstance(value, str) \
        and value.strip().lower().startswith(("http://", "https://"))


def cell_for_batch(batch: str, order=None) -> tuple[str, str]:
    """批次号 YYYY-MM → 该月的格(源, 类型)。非法批次号 ValueError。"""
    if not BATCH_RE.match(batch or ""):
        raise ValueError(
            f"批次号必须是 YYYY-MM(2026-12 起算),got {batch!r}")
    order = DEFAULT_CELL_ORDER if order is None else tuple(order)
    year, month = int(batch[:4]), int(batch[5:7])
    idx = (year * 12 + month) - (EPOCH_BATCH_YEAR * 12 + EPOCH_BATCH_MONTH)
    return order[idx % len(order)]


def parse_order(spec: str | None) -> tuple[tuple[str, str], ...] | None:
    """--order "源:类型,..." → 格元组序列;None 原样返回。"""
    if spec is None:
        return None
    cells = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        source, _, kind = part.partition(":")
        if not source or not kind:
            raise ValueError(f"--order 项必须是 源:类型, got {part!r}")
        cells.append((source, kind))
    if not cells:
        raise ValueError("--order 至少要有一格")
    return tuple(cells)


def worklist_filename(batch: str, source: str, kind: str) -> str:
    """清单文件名;不含 `|`(评审 P2-6)。"""
    return f"keyed-verdict-worklist-{batch}--{source}--{kind}.json"


def _threatfox_raw_refs(src) -> dict[str, list[str]]:
    """threatfox 原始文件一遍读:canonical → [reference 原文]。

    列映射与归一函数直接用源类现有的(skip_lines / _DOMAIN_NORMS /
    _HASH_ALGOS + _keys.normalize_hash + threatfox._clean),不抄第二份
    列名;reference 在下标 11(表头实测,见模块头注释)。行守卫同
    harvest_keys(len<6 跳过);canonical 算不出(归一函数拒收)的行
    照样跳过——抽样框只含索引里收下的键,这里多收无益(宁少算);
    声明算法与值长度不符的行同生产 harvest_keys 跳过(评审 P2-2:
    声明 sha256_hash 的 32 位值会归成 md5: 键,出处表不该挂)"""
    from .._sources.threatfox import _clean
    cls = type(src)
    out: dict[str, list[str]] = {}
    with open(src._path, "r", encoding="utf-8") as f:
        for _ in range(cls.skip_lines):
            next(f, None)
        for row in csv.reader(f, skipinitialspace=True):
            if len(row) < 6:
                continue
            ioc_type = _clean(row[3])
            value = _clean(row[2])
            if ioc_type in cls._DOMAIN_NORMS:
                canonical = cls._DOMAIN_NORMS[ioc_type](value)
            elif ioc_type in cls._HASH_ALGOS:
                canonical = normalize_hash(value)
                # 声明与长度对不上 = 算法前缀不符 → 跳过(同生产 harvest_keys)
                if canonical is not None and not canonical.startswith(
                        f"{cls._HASH_ALGOS[ioc_type]}:"):
                    continue
            elif ioc_type == "hash":
                canonical = normalize_hash(value)
            else:
                continue
            if not canonical:
                continue
            ref = row[11].strip() if len(row) > 11 else ""
            # 设计稿出处表口径:空、none、纯文字都不算链接 → 不收
            # (has_reference 与清单 references 里只有真链接)。
            if is_http_link(ref):
                out.setdefault(canonical, []).append(ref)
    return out


def _harvest_refs(src, field: str) -> dict[str, list[str]]:
    """其余四源:跑生产的 harvest_keys()(原始文件 + 生产的取键函数),
    从证据 extra 取出处字段;只收 http(s) 链接(is_http_link 判,与
    threatfox 路径同口径;评审 P2-1:netapi_domains 的 evidence 纯文字
    不进 references——原文不丢,还在 index_rows[].extra.evidence 里)。
    canonical 与出处天然同行,url 键派生的域名键带上同一行出处
    (urlhaus 的域名键即此形)。"""
    out: dict[str, list[str]] = {}
    for canonical, ev in src.harvest_keys():
        extra = ev.extra if hasattr(ev, "extra") else (ev.get("extra") or {})
        ref = extra.get(field) if isinstance(extra, dict) else None
        if is_http_link(ref):
            out.setdefault(canonical, []).append(ref.strip())
    return out


def build_worklist(*, batch: str, source: str, kind: str,
                   frame_keys: list[str], sample: list[str],
                   refs_map: dict[str, list[str]], rows_lookup,
                   reconcile: str = "complete", reconcile_note: str = "",
                   seed: int | None = None,
                   index_epoch: int | None = None) -> dict:
    """纯函数:抽样结果 → 待核清单 dict(写文件在 run())。

    每条:规范键、类型、源、证据索引里这条键的全部字段(rows_lookup 的
    返回,原样)、出处链接列表、has_reference、frame/batch/pilot,以及
    留给核对人填的空字段(verdict / ctype_ok / human_ctype /
    undetermined_reason / basis / reference_opened)。

    batch 字段(头部与每条)= `<YYYY-MM>--<源>--<类型>`(设计稿 §1.5:
    与文件名同一串,进了 key_verdicts.jsonl 单看 batch 认得出格子);
    种子串仍用 YYYY-MM(两个变量分开,评审 P2-4)。头部 index_epoch
    记证据索引纪元:同月同批 = 同纪元同批(评审 P2-5,源刷新后重跑
    可比对纪元)。条目列表键名固定 items;追加入口(key_verdicts
    ._load_batch)items 与旧口径 entries 都认(#1440),核对人拿本清单
    原样追加不用改键名;头部 reconcile 会以 index_reconcile 落进
    裁决行,对账不完整的批次样本不进对照表(设计稿 §3.1)。
    """
    if seed is None:
        seed = stable_seed(f"key-verdict|{batch}|{source}|{kind}")
    batch_id = f"{batch}--{source}--{kind}"
    items = []
    for key in sample:
        raw_refs = refs_map.get(key, [])
        # 网址条目派生的域名键会有多行出处 → 域名键最多 3 个(设计稿 §1.5)
        refs = raw_refs[:DOMAIN_REF_CAP if kind == "domain" else None]
        items.append({
            "key": key,
            "kind": kind,
            "source": source,
            "index_rows": rows_lookup(key),
            "references": refs,
            "has_reference": any(is_http_link(r) for r in refs),
            "frame": "index-accused",
            "batch": batch_id,
            "pilot": False,
            "verdict": None,
            "ctype_ok": None,
            "human_ctype": "",
            "undetermined_reason": None,
            "basis": [],
            "reference_opened": None,
        })
    return {
        "schema": _SCHEMA,
        "batch": batch_id,
        "source": source,
        "kind": kind,
        "frame": "index-accused",
        "seed": seed,
        "index_epoch": index_epoch,
        "frame_size": len(frame_keys),
        "sampled": len(sample),
        "n_lt_30": len(frame_keys) < SAMPLE_N,
        "reconcile": reconcile,
        "reconcile_note": reconcile_note,
        "has_reference_n": sum(1 for it in items if it["has_reference"]),
        "notices": list(NOTICES),
        "items": items,
    }


def worklist_text(res: dict) -> str:
    """人读尾注(统计;键本身不回显)。"""
    rate = (res["has_reference_n"] / res["sampled"]) if res["sampled"] else 0.0
    lines = [
        f"[cell] {res['batch']} → {res['source']} × {res['kind']}",
        f"[frame] 证据索引被指控的条目 {res['frame_size']} 条"
        + ("(n<30,全取)" if res["n_lt_30"] else ""),
        f"[sample] {res['sampled']} 条 (seed={res['seed']})",
        f"[refs] 有出处 {res['has_reference_n']}/{res['sampled']} = "
        f"{rate:.1%}(可核率 = 带 http(s) 出处链接的样本条数占比)",
        f"[reconcile] {res['reconcile']}"
        + (f"({res['reconcile_note']})" if res["reconcile_note"] else ""),
        f"[file] {res['file']}",
        "[notice] 网址条目本身不要在浏览器打开;只打开发布者给的出处页面;"
        "评估代码不抓任何链接。",
    ]
    return "\n".join(lines)


def run(batch, *, registry=None, out_dir=None, order=None) -> dict:
    """CLI 入口:定格 → 抽样 → 读出处 → 写清单文件,返回统计 dict。

    清单不入仓(IP_RADAR_EVAL_DIR 缺省随 data_dir 派生 = <data_dir>/eval,
    #1700;checkout 上即 backend/data/eval,月轮即
    backend/data/eval/<env>;--out 覆盖)。数据目录没有能读的证据索引
    证据索引读不了(含 no_index / unreadable / raw_missing)抛
    ValueError;当月格的源不在池里 / 证据索引读不了
    (含 raw_missing)/ 该类型零被指控的条目 / 原始文件读不了(取不了出处列)
    抛 ValueError(fail loud,不拿空清单冒充读数;评审 P1:OSError 统一
    包成 ValueError,__main__ 的 --json 信封才接得住)。"""
    cells = parse_order(order)
    cell = cell_for_batch(batch, cells)
    source_name, kind = cell

    if registry is None:
        import ipdb._registry as registry
    sources = {getattr(s, "name", str(s)): s
               for s in pool_sources(registry)}
    src = sources.get(source_name)
    if src is None:
        raise ValueError(
            f"当月格 {source_name}×{kind}:源不在带证据索引的源池里(禁用或无证据索引)")

    states = collect_pool([src])
    state = states[0]
    if state["reconcile"] not in ("complete", "incomplete"):
        raise ValueError(
            f"当月格 {source_name}×{kind}:证据索引读不了"
            f"({state['reconcile']})")
    kind_map = state["kinds"].get(kind) or {}
    frame_keys = sorted(k for k, a in kind_map.items() if a.get("accused"))
    if not frame_keys:
        raise ValueError(
            f"当月格 {source_name}×{kind}:证据索引里零被指控的条目,不出空清单")

    seed = stable_seed(f"key-verdict|{batch}|{source_name}|{kind}")
    sample = sample_keys(frame_keys, seed, SAMPLE_N)

    # 评审 P1(r2):ransomware_live 原始文件缺失时 harvest_keys 静默
    # 零产出(不抛 OSError),会在下面出一份「有出处 0/30」的清单冒充
    # 读数——存在性守卫先行拦下,统一 fail loud。
    raw = getattr(src, "_path", None)
    if raw is None or not Path(raw).exists():
        raise ValueError(
            f"当月格 {source_name}×{kind}:原始文件读不了,"
            f"取不了出处列(raw file missing)")

    try:
        if source_name == "threatfox":
            refs_map = _threatfox_raw_refs(src)
        elif source_name in REFERENCE_EXTRA_FIELDS:
            refs_map = _harvest_refs(src, REFERENCE_EXTRA_FIELDS[source_name])
        else:
            raise ValueError(
                f"源 {source_name} 不在出处列小表里(五源之外没有出处口径)")
    except OSError as e:
        # 评审 P1:原始文件删掉/读不了时四源裸栈——OSError 包装兜四源;
        # ransomware_live 文件缺失时 harvest_keys 静默零产出,靠上面的
        # 存在性守卫拦(fail loud,不拿空清单冒充读数)。
        raise ValueError(
            f"当月格 {source_name}×{kind}:原始文件读不了,"
            f"取不了出处列({e})") from e

    wl = build_worklist(
        batch=batch, source=source_name, kind=kind,
        frame_keys=frame_keys, sample=sample, refs_map=refs_map,
        rows_lookup=src.query_key,
        reconcile=state["reconcile"],
        reconcile_note=state.get("reconcile_note") or "",
        seed=seed,
        index_epoch=state["epoch"])
    target = Path(out_dir) if out_dir else report_dir_default()
    target.mkdir(parents=True, exist_ok=True)
    path = target / worklist_filename(batch, source_name, kind)
    path.write_text(json.dumps(wl, ensure_ascii=False, indent=1) + "\n",
                    encoding="utf-8")
    return {
        "file": str(path),
        "batch": batch,
        "source": source_name,
        "kind": kind,
        "seed": seed,
        "frame_size": wl["frame_size"],
        "sampled": wl["sampled"],
        "n_lt_30": wl["n_lt_30"],
        "reconcile": wl["reconcile"],
        "reconcile_note": wl["reconcile_note"],
        "has_reference_n": wl["has_reference_n"],
    }


def report_dir_default() -> Path:
    """清单缺省落点 = 评估报告根(cli_config.report_dir,env 感知);
    单独小函数免测试 reload 缝(REPORT_DIR 是导入期快照)。"""
    from .cli_config import report_dir
    return report_dir()
