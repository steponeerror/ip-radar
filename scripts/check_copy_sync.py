#!/usr/bin/env python3
r"""check_copy_sync.py — 文案多落点同步门(correct 技能类 2,层② CI 门)。

问题形态(i18n_literal_keys.test.ts 只兜「键缺失」,兜不住另一形态):
同一句文案在 locale、contrast_scan.py 自检等待串、测试断言、MANUAL 手册转述
多处各写一份,改一处漏多处。近 7 天发作:PR #1249 / 7971ee34e(#1246 关系段
空态文案统一后 contrast 等待串没同步,单独一刀修;手册第三处(MANUAL 关系段空态句)并入
#1250)、#1247 P2-3(closeRecovered 确认句范围说得比实现大)、d978e4bec(#991
truncatedLines 插值参数漏 ?? 0)、65f3a5097(#1175 P2,400 文案改通用说法后
docstring/测试措辞再对齐)。

机制:本脚本维护一份「同一句文案的多个落点」名单(ROSTER)。每条 =
规范落点(zh-CN.json 的 key,或后端代码里的字面量)+ 镜像落点列表,镜像按
策略核:
- same-key       镜像 locale(en.json)必须有同名 key(措辞允许意译,只核键在);
- canonical-text 镜像文件必须出现「现规范文案」本体(from: zh 缺省 / en)——
                 contrast 自检等待串这一类:文案改了它没跟,等于等待旧文案,
                 首轮 CI 红(#1249 首轮即此处漏);
- canonical-each 镜像文件必须同时出现 zh 与 en 现文案(测试断言常写 zh|en
                 双语正则,两个语种的现文案都得在文本集合里);en 键缺失即红,
                 不静默当空串(review-1254 P2-1);
- literal        「互相点名」落点:名单登记一个短语,先对账——该短语必须仍是
                 规范现文案(.from 语种,缺省 zh)的子串,规范文案把它删了即红
                 (review-1254 P1:原实现只查名单写死的串,规范文案删掉点名
                 短语后镜像成了空 check);再查短语仍在镜像文件里;
- keyphrase      规范文本前 N 字出现在镜像文件(MANUAL 转述句不逐字);
                 review-1254 P2-2:N 缺省时 ≤16 字取全文(「未查询到关联数据」
                 正好 8 字,截前 8 字对它没有余量),更长才截 8;
- usage-shape    镜像文件里凡含 anchor 的行都必须命中 must_match 正则
                 (truncatedLines 判例:插值处必须带 ?? 0 缺省,d978e4bec);
                 min_hits 设最少命中数(T3:contrast 等待串两处只改一处时
                 命中数不足,#1249 原样)。

名单初版登记近 7 天出过事的组(见各条 why 注释)。名单靠手工登记,新文案
多落点没登记就漏——门只保已知的;文案整组一起改 = 各处同步更新,门照绿。
「文案是否过期/范围是否说大了」(#1247 P2-2)是判断题,归文档层,不机械化。

名单本体在 scripts/copy_sync_roster.json(#2148 外置):登记一句话只改 JSON;
值里 {"$const": 常量名} 引用本文件常量区的文案常量(单拼写纪律,名字须在
加载段的 _ROSTER_CONSTS 白名单里),条目的 note 字段是搬运过来的名单注释。
新登记一组文案:通常只改 JSON(需要新常量时在常量区加常量、并把名字登记
进 _ROSTER_CONSTS)。

已知限制(review-1254 P2-5,现在七组都不触):文本策略是纯子串,文案里若出现
正则元字符,测试文件里会写成 `\.` 或插值形态,子串对不上会误红——比对时把
两侧的反斜杠剥掉再对一次兜常见形态;usage-shape 的 anchor 绑死变量名
`truncated`,改名要连名单一起改。

已知限制(correct 第二刀 T3 补记,两条都是「门不管」而不是「门会拦」):
1. 名单靠手工登记(ROSTER),没登记的文案组这道门一概不核;
2. contrast_scan.py 里还有五处没登记的写死中文等待串(标题「关系」两处、
   「立即更新」「演示模式」「确定清除」各一处),本票不动,登记与否待后续票。

跑法(仓根或 backend/,与 check_source_counts.py 同风格):
  python scripts/check_copy_sync.py   # 退出码 0=绿;1=红,逐条 file:line + 修法
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
ZH_LOCALE = "frontend/src/i18n/locales/zh-CN.json"
EN_LOCALE = "frontend/src/i18n/locales/en.json"
# Second Edge CC BY 4.0 署名串(上游 intel 页逐字;#1433 许可合规文案,#1007
# 红线同款 literal 防漂:规范侧 literal == text 整句受保护)。
SECOND_EDGE_ATTRIBUTION = ("Threat data from Second Edge (https://www.second-edge.com/intel.html), licensed under CC BY 4.0")

# #1007 红线成文句(B.1 原文,所有者 2026-12-18 定稿):单一拼写源,
# 名单条与测试夹具都引用这里,不许各自手抄。
ZH_REDLINE = ("IP Radar 不向任何线上服务要情报,也不把你要查的东西交给第三方。"
              "唯一的外发是本实例自己部署的递归解析器发出的域名查询:每天一轮,"
              "只查情报源列出的域名和 URL 的主机。每条解析记录都带着查询时间、"
              "回答的解析器和答案;原始记录原样保留,随时可以回算。")
# #1578 cron 车道轮失败告警的手册句(中英各一;ROSTER 两条与 test_check_copy_sync
# 的最小夹具同源单拼写,不许各自手抄)。
ZH_CRON_FAIL_ALERT = ("按轮号去重——补一行 `round_failed` 台账并经 apprise 外发一次告警")
EN_CRON_FAIL_ALERT = ("deduplicates by round id — appends one `round_failed` ledger row and sends a")

# #1626 容器日志读法的手册句(中英各一;ROSTER 两条与 #1578 cron-fail 同型)。
# #1864 物化内存预算句(中英手册各一;README 双语各有转述,#1578 同型双人组
# + README keyphrase 镜像)。句子改了连 literal 与两条 README 镜像一起改。
ZH_MEM_BUDGET = ("每个源物化时有内存预算 **500 MB**(由离线物化脚本 `scripts/materialize_source.sh` 执行;峰值超线的离线构建不生效,少数源在限额表里各有自己的上限、超自己的上限才拒")
EN_MEM_BUDGET = ("materialization memory budget of **500 MB** applied by the offline materialization script (`scripts/materialize_source.sh`; offline builds over the line are rejected; a few sources each carry a higher limit of their own in the limit table — rejected only past their own limit")
# 与 README 逐字一致(#1868 P2-7:keyphrase 只查规范句前 8 字,查不到这
# 个常量,它必须自己跟 README 同步)。
ZH_MEM_BUDGET_README = ("每个源物化时有内存预算 500 MB，峰值超 500 MB 的离线构建不生效；少数老源本来就超过 500 MB，它们各有一条更高的上限，只超自己的上限才拒")
EN_MEM_BUDGET_README = ("every source has a 500 MB materialization memory budget; offline builds whose peak exceeds it are rejected; a few long-standing sources are already over 500 MB and each carries a higher limit of its own — rejected only past that limit")

ZH_LOG_HEALTH = ("compose 健康轮每 30 秒从容器内 127.0.0.1 打的 `GET /api/db-status` 不产生 access log 行（4xx/5xx 仍保留）")
EN_LOG_HEALTH = ("those hits do not produce access-log lines (4xx/5xx are still kept)")

# #2116:db-status「新库加载失败,仍在用上一纪元」告警句。后端常量
# backend/ipdb/_registry.py 的 RELOAD_FAILED_WARN_PREFIX 是唯一规范落点,
# 测试断言与中文手册逐字跟它;英文手册单独一条。
ZH_RELOAD_FAILED = ("新库加载失败,仍在用上一纪元")
EN_RELOAD_FAILED = ("Reload failed, still serving the previous epoch")

# #1651 加源流程 data_license 强制核对步的手册句(中英各一;#1578 同型双人组)。
ZH_LICENSE_GATE = ("加源流程含强制的 data_license 核对步:许可不明不再作为拒收理由(2026-12-28 所有者裁),照常过其余各关;许可不明的源加进来时写 `unknown` 并开补证票")
EN_LICENSE_GATE = ("The add-source flow includes a mandatory data_license check: if the upstream license text cannot be verified, "
                   "that alone is no longer a reason to reject (owner ruling 2026-12-28); the source still passes the remaining gates, "
                   "and when admitted the value is `unknown` plus a follow-up evidence ticket")
# #2170 锁让渡句:手册双语各一句(哈希留档补播段尾),状态词「让人,等锁」与 _LAG_TAG 同词防漂。
ZH_YIELD_STATUS_WORD = "让人,等锁"   # (评审 2173 P3-3)literal 镜像钉 _store.py 的 _LAG_TAG 同词
ZH_YIELD_TAG = ("等锁的归档插进去先做、本源拿回锁接着跑,已提交的批不重算;让渡窗口里状态接口给该源标「让人,等锁」,不算卡死也不算落后")
EN_YIELD_TAG = ("a waiting archive cuts in first, and the round re-acquires the lock and resumes with committed "
                "batches never recomputed; during such a yield window the status endpoint marks the source as \"yielding\" "
                "(让渡中,「让人,等锁」) — neither stuck nor behind.")

# #1917 声明文件后缀句:手册双语各一句(五步第①条尾,同句多址防漂)。
ZH_DECL_SUFFIX = ("文件必须用 `.yaml` 或 `.yml` 后缀(两种都认,大小写不敏感);其它后缀的文件扫描时跳过并打一行 WARN")
EN_DECL_SUFFIX = ("the file must use a `.yaml` or `.yml` suffix (both accepted, case-insensitive); "
                  "files with any other suffix are skipped with a WARN line at scan time")

# #1651 r2:sgitf_ai_agents #1457 ③ 裁决口径句(#1808 回修 P1-2 起手册署名段
# 改按许可判行、名单删除,#1457 ③ 裁决句只剩源表行落点,中英两人组;
# zh 源表行用全角标点)。
ZH_SGITF_ROW = ("许可原文未取得，所有者裁直接收录、不发邮件不下线（#1457 ③），无在途确认，值仅作状态标记")
EN_SGITF_ROW = ("license text not obtained, owner ruled direct admission with no email / no takedown "
                "(#1457 ③), no confirmation in flight, value is a status marker only; domain rows only")
# #1808 回修:署名段不再带裁决句 → 段落钉条改指源表行同串(见各登记条 why)。
ZH_SGITF_ATTR = ZH_SGITF_ROW
EN_SGITF_ATTR = EN_SGITF_ROW

# #1859 票 D:手册「暂不支持」句(review-1901 发现中英两句不一致——英文句
# 里有「Keyed sources」,键行词汇落地后这句必须去掉,两边都改成同样四项)。
ZH_MANUAL_NOT_SUPPORTED = ("**暂不支持。**带密钥的源、读本机文件的源、条目数比上次掉一半就拒绝生效、文件夹自动监听。")
EN_MANUAL_NOT_SUPPORTED = ("**Not yet supported.** Sources that need an API key, sources read from local files, "
                           "rejecting a source whose entry count dropped by half since last time, directory auto-watching.")

# #1626 热修:容器日志时间戳读法的手册句(中英各一;json-file 无时间戳
# log-opt,生产被 `unknown log opt 'timestamps'` 拒后改写为 docker logs
# --timestamps + 行内 asctime 口径)。
ZH_LOG_TS = ("每行日志带应用级 UTC 时间戳（行内 asctime，对时以它为准）")
EN_LOG_TS = ("every log line carries an application-level UTC timestamp "
             "(in-line asctime; trust it for clock correlation)")

EN_REDLINE = ("IP Radar never fetches intelligence from online services and "
              "never hands your queries to a third party. The only outbound "
              "traffic is DNS: the recursive resolver bundled with this "
              "instance looks up, once a day, the domain names and URL hosts "
              "listed by your intel sources. Every resolution record carries "
              "the time it was observed, the resolver that answered, and the "
              "answer itself; the raw records are kept unchanged and can be "
              "replayed.")

POLICIES = ("same-key", "canonical-text", "canonical-each", "literal",
            "keyphrase", "usage-shape")

# 名单:每条 id 唯一、why 必须带 PR 号(卫生:防「待查」混入,同
# check_source_counts 的例外须带原因)。
# 名单本体在 scripts/copy_sync_roster.json(数据文件,#2148 外置):登记一句话
# 只改 JSON;值里 {"$const": 常量名} 引用上方文案常量(单拼写纪律,含
# ZH/EN_SGITF_ATTR 别名对)。条目里的 note 字段 = 原名单块里的注释(逐条搬运)。
_ROSTER_PATH = Path(__file__).with_name("copy_sync_roster.json")

# 允许被 $const 引用的常量名(与名单实际引用一一对应):写成白名单而不是
# 「模块里有什么都能引」,写错名字在加载时当场报 ValueError。
_ROSTER_CONSTS = (
    "EN_CRON_FAIL_ALERT", "EN_DECL_SUFFIX", "EN_LICENSE_GATE", "EN_YIELD_TAG", "EN_LOCALE",
    "EN_LOG_HEALTH", "EN_LOG_TS", "EN_MANUAL_NOT_SUPPORTED", "EN_MEM_BUDGET",
    "EN_MEM_BUDGET_README", "EN_REDLINE", "EN_RELOAD_FAILED", "EN_SGITF_ATTR",
    "EN_SGITF_ROW", "SECOND_EDGE_ATTRIBUTION", "ZH_CRON_FAIL_ALERT",
    "ZH_DECL_SUFFIX", "ZH_LICENSE_GATE", "ZH_YIELD_STATUS_WORD", "ZH_YIELD_TAG", "ZH_LOCALE", "ZH_LOG_HEALTH",
    "ZH_LOG_TS", "ZH_MANUAL_NOT_SUPPORTED", "ZH_MEM_BUDGET",
    "ZH_MEM_BUDGET_README", "ZH_REDLINE", "ZH_RELOAD_FAILED", "ZH_SGITF_ATTR",
    "ZH_SGITF_ROW",
)


def _resolve(node: Any) -> Any:
    """递归解析 {"$const": 名字};只认「仅含一个键 $const」的对象,其余结构原样递归。"""
    if isinstance(node, dict):
        if set(node.keys()) == {"$const"}:
            name = node["$const"]
            if name not in _ROSTER_CONSTS:
                raise ValueError(
                    f"copy_sync_roster.json: $const 指向未登记的常量 {name!r}")
            return globals()[name]
        return {k: _resolve(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_resolve(v) for v in node]
    return node


def _load_roster() -> list[dict[str, Any]]:
    """读 JSON 名单并解掉 $const(测试按 __file__ 路径加载本脚本,不按 cwd 找数据文件)。"""
    raw = json.loads(_ROSTER_PATH.read_text(encoding="utf-8"))
    return _resolve(raw)


ROSTER: list[dict[str, Any]] = _load_roster()


def _load_locale(root: Path, rel: str) -> dict[str, str]:
    return json.loads((root / rel).read_text(encoding="utf-8"))


def _lines_of(root: Path, rel: str) -> list[str] | None:
    """文件按行读;不存在返回 None(调用方转成 RED,不让 FileNotFoundError 冒成回溯)。"""
    path = root / rel
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def _contains(lines: list[str] | None, needle: str) -> bool:
    """子串在不在;review-1254 P2-5:两侧剥反斜杠再对一次,兜测试文件把
    文案里的正则元字符写成 `\\.` 的常见形态。"""
    if lines is None:
        return False
    plain = needle.replace("\\", "")
    return any(needle in line or plain in line.replace("\\", "") for line in lines)


def _doc_number(tok: str) -> int | None:
    """解析文档数词(#2013):阿拉伯、汉字(一~九十九,「十」=10)、英文词
    (one~nineteen、整十、twenty-two 复合),解析不了回 None。与
    check_source_counts 的 _num 各自独立实现(两闸不互相导入,运行入口
    可能是任意 cwd 下直接执行脚本)。"""
    tok = tok.strip()
    if tok.isdigit():
        return int(tok)
    zh_digits = {"一": 1, "二": 2, "三": 3, "四": 4, "五": 5,
                 "六": 6, "七": 7, "八": 8, "九": 9}
    if tok and all(ch in zh_digits or ch == "十" for ch in tok) and "十" in tok:
        tens_str, _, ones_str = tok.partition("十")
        tens = zh_digits.get(tens_str, 1 if tens_str == "" else None)
        ones = zh_digits.get(ones_str, 0 if ones_str == "" else None)
        if tens is not None and ones is not None and tens >= 1:
            return tens * 10 + ones
    en_ones = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
               "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
               "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14,
               "fifteen": 15, "sixteen": 16, "seventeen": 17,
               "eighteen": 18, "nineteen": 19}
    en_tens = {"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
               "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90}
    low = tok.lower().replace("\u00a0", " ")
    if low in en_ones:
        return en_ones[low]
    m = re.fullmatch(r"([a-z]+)(?:[-\s]([a-z]+))?", low)
    if m and m.group(1) in en_tens:
        tail = m.group(2)
        if tail is None:
            return en_tens[m.group(1)]
        # review-2020 P2:复合尾数只认个位 1–9(en_ones 里的 ten~nineteen 是
        # 独立数词,不接在 tens 后——「twenty-ten」这类笔误要解析不了、回 None)。
        if tail in en_ones and en_ones[tail] <= 9:
            return en_tens[m.group(1)] + en_ones[tail]
    return None


def check(root: Path, roster: list[dict[str, Any]] | None = None) -> list[str]:
    """跑一遍名单,返回人类可读的失败条目(file:line + 修法);空表 = 绿。"""
    failures: list[str] = []
    entry_numbers: dict[str, int | None] = {}  # literal_re 捕获的数字槽(#2013),成对对账用
    locales: dict[str, dict[str, str]] = {}
    for rel in {ZH_LOCALE, EN_LOCALE}:
        try:
            locales[rel] = _load_locale(root, rel)
        except (OSError, ValueError) as exc:
            failures.append(f"{rel}: locale 读不了({exc})")
            locales[rel] = {}

    def canon_text(entry: dict[str, Any], lang: str) -> str | None:
        canon = entry["canonical"]
        if canon.get("key"):
            rel = ZH_LOCALE if lang == "zh" else EN_LOCALE
            return locales[rel].get(canon["key"])
        return canon.get("text") if lang == "zh" else None

    for entry in roster or ROSTER:
        canon = entry["canonical"]
        canon_id = entry["id"]
        why = entry["why"]
        zh_text = canon_text(entry, "zh")
        if zh_text is None:
            where = canon.get("key") or canon.get("literal")
            failures.append(f"{canon['path']}: 规范文案取不到({where};名单条 {canon_id};{why})")
            continue
        # 数字槽骨架(#2013):literal_re 命中规范文件首行、捕获组为数字槽——
        # 数字值本身的真伪由 check_source_counts 派生腿管,这里只核骨架仍在、
        # 数字可解析、以及 number_same_as 成对的 zh/en 数字一致(#1450/#1576
        # 两案都是「一语改了另一语没跟」,数字是这类漂移的高发位)。先于
        # literal 存在性检查跑(否则一侧 literal 改坏会 continue 跳过、配对
        # 拿不到这侧数字,只红一侧漏掉对账)。
        skeleton = entry.get("literal_re")
        parsed: int | None = None
        if skeleton:
            pat = re.compile(skeleton)
            lines_now = _lines_of(root, canon["path"])
            # review-2020-r2 P2:_lines_of 对不存在的规范文件回 None,main() 先
            # schema 后无条件 check(),缺文件的树在这里崩 TypeError 而不是报红。
            hit = next(((i, m) for i, ln in enumerate(lines_now or [], 1)
                        for m in [pat.search(ln)] if m), None)
            if hit is None:
                failures.append(
                    f"{canon['path']}: 数字槽骨架「{skeleton}」无命中,名单条 {canon_id} 需改({why})"
                )
            else:
                # review-2020 P2:骨架无捕获组(或组未参与匹配)时 group(1) 取不到
                # ——记一条失败,不抛 AttributeError/IndexError。
                slot = hit[1].group(1) if pat.groups >= 1 else None
                if slot is None:
                    failures.append(
                        f"{canon['path']}:{hit[0]}: literal_re 无参与匹配的捕获组"
                        f"(名单条 {canon_id};{why})——骨架正则须含一个数字槽捕获组"
                    )
                parsed = _doc_number(slot) if slot is not None else None
                if parsed is None and slot is not None:
                    failures.append(
                        f"{canon['path']}:{hit[0]}: 数字槽「{slot}」解析不了"
                        f"(名单条 {canon_id};{why})"
                    )
            entry_numbers[canon_id] = parsed
        # review-2020 P1:骨架命中且数字可解析时跳过该条的 literal 存在性检查
        # ——literal 内嵌的数字由 check_source_counts 派生腿管,双语同步改数后
        # 这里不该红(否则「加源时本闸零改动」不成立)。骨架没命中或数字解析
        # 不了时照旧查 literal(名单句本身被改写仍要红,现有对账语义不退化)。
        if (canon.get("literal") and parsed is None
                and not _contains(_lines_of(root, canon["path"]), canon["literal"])):
            failures.append(
                f"{canon['path']}: 规范文本「{canon['literal']}」已不存在,名单条 {canon_id} 需改({why})"
            )
            continue
        # T3(correct 第二刀,#1254-fix P2-C):组级显式字段——规范现文案必须仍含
        # 点名短语,否则依赖它的镜像成空 check。红消息点名规范文件(原 literal
        # 分支里的规范侧对账逻辑,提到组级专管这条)。
        req = entry.get("canon_requires")
        if req and req not in zh_text:
            failures.append(
                f"{canon['path']}: 规范文案(键 {canon.get('key')})已不含点名短语"
                f"「{req}」,依赖它的镜像成空 check(名单条 {canon_id};{why})\n"
                f"  修法: {entry.get('canon_requires_fix', why)}"
            )

        for mirror in entry["mirrors"]:
            mrel = mirror["path"]
            policy = mirror["policy"]
            default_fix = f"把 {mrel} 与规范文案(名单条 {canon_id})同步:{why}"
            fix = mirror.get("fix", default_fix)
            mirror_lines = _lines_of(root, mrel)
            if mirror_lines is None:
                failures.append(
                    f"{mrel}: 镜像文件不存在(名单条 {canon_id};{why})\n  修法: 确认路径;挪走了就改名单"
                )
                continue
            if policy == "same-key":
                if mirror["key"] not in locales.get(mrel, {}):
                    failures.append(
                        f"{mrel}: 镜像键 {mirror['key']} 缺失(名单条 {canon_id};{why})\n"
                        f"  修法: en.json 补同名键(措辞可意译)"
                    )
            elif policy == "canonical-text":
                target = zh_text if mirror.get("from", "zh") == "zh" else \
                    canon_text(entry, "en")
                if not target:
                    failures.append(
                        f"{mrel}: en 规范键取不到,canonical-text(from: en)核不了"
                        f"(名单条 {canon_id};{why})\n  修法: en.json 补同名键"
                    )
                elif not _contains(mirror_lines, target):
                    failures.append(
                        f"{mrel}: 镜像里找不到现文案「{target}」——文案改了它没跟"
                        f"(名单条 {canon_id};{why})\n  修法: {fix}"
                    )
            elif policy == "canonical-each":
                zh_key = mirror.get("zh_key", canon.get("key"))
                en_key = mirror.get("en_key", canon.get("key"))
                missing: list[str] = []
                if not zh_key or zh_key not in locales[ZH_LOCALE]:
                    missing.append(f"zh 键 {zh_key} 取不到")
                elif not _contains(mirror_lines, locales[ZH_LOCALE][zh_key]):
                    missing.append(locales[ZH_LOCALE][zh_key])
                if not en_key or en_key not in locales[EN_LOCALE]:
                    missing.append(f"en 键 {en_key} 取不到")
                elif not _contains(mirror_lines, locales[EN_LOCALE][en_key]):
                    missing.append(locales[EN_LOCALE][en_key])
                if missing:
                    failures.append(
                        f"{mrel}: 断言文本集合里找不到现文案 {'/'.join(missing)}"
                        f"(名单条 {canon_id};{why})\n  修法: {fix}"
                    )
            elif policy == "literal":
                # review-1254 P1:先对账——点名短语必须仍是规范现文案的子串,
                # 规范文案删掉它 = 镜像成空 check,红并跳过文件检查。
                source = zh_text if mirror.get("from", "zh") == "zh" else \
                    canon_text(entry, "en")
                if not source or mirror["text"] not in source:
                    failures.append(
                        f"{canon['path']}: 规范文案已不含点名短语「{mirror['text']}」,"
                        f"镜像 {mrel} 成空 check(名单条 {canon_id};{why})\n  修法: {fix}"
                    )
                elif not _contains(mirror_lines, mirror["text"]):
                    failures.append(
                        f"{mrel}: 互相点名的短语「{mirror['text']}」在镜像里找不到"
                        f"(名单条 {canon_id};{why})\n  修法: {fix}"
                    )
            elif policy == "keyphrase":
                # review-1254 P2-2:≤16 字取全文(截前 8 字对短文案没有余量)。
                limit = mirror.get("chars")
                if limit is None:
                    limit = len(zh_text) if len(zh_text) <= 16 else 8
                phrase = zh_text[:limit]
                if not _contains(mirror_lines, phrase):
                    failures.append(
                        f"{mrel}: 手册转述句不含现文案关键短语「{phrase}」"
                        f"(名单条 {canon_id};{why})\n  修法: {fix}"
                    )
            elif policy == "usage-shape":
                pattern = re.compile(mirror["must_match"])
                hits = [line for line in mirror_lines if mirror["anchor"] in line]
                # T3(correct 第二刀):min_hits 最少命中数——「同一个句子两处
                # 等待串只改一处」(#1249 原样)时 anchor 仍命中、形状也合,只有
                # 数量不对;不设缺省 1(即至少命中一次)。
                floor = mirror.get("min_hits", 1)
                if len(hits) < floor:
                    failures.append(
                        f"{mrel}: anchor「{mirror['anchor']}」命中 {len(hits)} 处,"
                        f"少于要求 {floor}(名单条 {canon_id};{why})\n"
                        f"  修法: {fix}"  # 修批 P2-2(review-1271,#1274):原句写死 contrast 场景,换组级 fix
                    )
                else:
                    for i, line in enumerate(mirror_lines, 1):
                        if mirror["anchor"] in line and not pattern.search(line):
                            failures.append(
                                f"{mrel}:{i}: 调用形态不符 must_match(名单条 {canon_id};{why})\n"
                                f"  修法: {fix}"
                            )
            else:  # pragma: no cover — ROSTER schema 由单测钉死,防御分支
                failures.append(f"名单条 {canon_id}: 未知策略 {policy}")
    # 成对数字对账(#2013):number_same_as 指向的另一语条目数字必须相等。
    # 一方解析不了/骨架缺失时已在上方红过,这里只对两个都解析成功的比对。
    for entry in roster or ROSTER:
        pair_id = entry.get("number_same_as")
        if not pair_id:
            continue
        mine = entry_numbers.get(entry["id"])
        other = entry_numbers.get(pair_id)
        if mine is None or other is None:
            continue
        if mine != other:
            failures.append(
                f"名单条 {entry['id']} 与 {pair_id}: zh/en 数字不一致"
                f"({entry['id']}={mine}, {pair_id}={other})——两语句子必须一起改"
            )
    return failures


def validate_schema(root: Path | None = None,
                    roster: list[dict[str, Any]] | None = None) -> list[str]:
    """名单 schema 校验(id 唯一、字段齐、策略合法、why 带 PR 号、键/文件真实
    存在、must_match 可编译;review-1254 P2-4:吃 --root,不再只看全局)。"""
    problems: list[str] = []
    root = root or REPO_ROOT
    locales: dict[str, dict[str, str]] = {}
    for rel in {ZH_LOCALE, EN_LOCALE}:
        try:
            locales[rel] = _load_locale(root, rel)
        except (OSError, ValueError) as exc:
            problems.append(f"{rel}: locale 文件读不了({exc})")
            locales[rel] = {}
    seen_ids: set[str] = set()
    for entry in roster or ROSTER:
        eid = entry.get("id", "<缺 id>")
        if not re.search(r"#\d+", entry.get("why", "")):
            problems.append(f"名单条 {eid}: why 必须带 PR 号(#NNNN)")
        for field in ("canonical", "mirrors"):
            if field not in entry:
                problems.append(f"名单条 {eid}: 缺 {field}")
        if "note" in entry and not isinstance(entry["note"], str):
            problems.append(f"名单条 {eid}: note 须为字符串(#2148:搬运名单注释的落点)")
        canon = entry.get("canonical", {})
        canon_key = canon.get("key")
        canon_path = canon.get("path")
        if canon_key:
            if canon_key not in locales.get(canon_path, {}):
                problems.append(f"名单条 {eid}: 规范键 {canon_key} 在 {canon_path} 不存在")
        elif not canon.get("literal"):
            problems.append(f"名单条 {eid}: canonical 需 key 或 literal")
        req = entry.get("canon_requires")
        if req is not None:
            if not isinstance(req, str) or not req:
                problems.append(f"名单条 {eid}: canon_requires 须非空字符串")
            elif canon_key:
                zh_src = locales.get(canon_path, {}).get(canon_key)
                if zh_src is not None and req not in zh_src:
                    problems.append(
                        f"名单条 {eid}: canon_requires 点名短语「{req}」不在规范现文案里(空 check)"
                    )
        skeleton = entry.get("literal_re")
        if skeleton is not None:
            try:
                pat = re.compile(skeleton)
            except re.error as exc:
                problems.append(f"名单条 {eid}: literal_re 编译不了({exc})")
            else:
                # review-2020 P2:骨架须至少一个捕获组(数字槽),schema 就拦——
                # 否则 check() 里 group(1) 取不到,崩栈而不是报红。
                if pat.groups < 1:
                    problems.append(
                        f"名单条 {eid}: literal_re 需至少一个捕获组(数字槽)"
                    )
                lit = canon.get("literal")
                # review-2020-r2 P2:fullmatch 而非 search——骨架必须覆盖整条
                # literal(只挖掉数字槽),否则骨架窄于 literal 时没盖住的那截
                # 措辞永久失查。
                if lit and pat.fullmatch(lit) is None:
                    problems.append(
                        f"名单条 {eid}: literal_re 未完整覆盖 canonical literal(骨架窄于 literal)"
                    )
                elif not lit and canon_key:
                    zh_src = locales.get(canon_path, {}).get(canon_key)
                    if zh_src is not None and pat.search(zh_src) is None:
                        problems.append(
                            f"名单条 {eid}: literal_re 在规范现文案里无命中(空 check)"
                        )
        pair = entry.get("number_same_as")
        if pair is not None:
            all_ids = {e.get("id") for e in (roster or ROSTER)}
            if pair not in all_ids:
                problems.append(f"名单条 {eid}: number_same_as 指向不存在的条目 {pair}")
        if canon_path and not (root / canon_path).is_file():
            problems.append(f"名单条 {eid}: 规范文件 {canon_path} 不存在")
        for mirror in entry.get("mirrors", []):
            policy = mirror.get("policy")
            if policy not in POLICIES:
                problems.append(f"名单条 {eid}: 未知策略 {policy}(合法: {POLICIES})")
                continue
            mrel = mirror.get("path")
            if mrel and not (root / mrel).is_file():
                problems.append(f"名单条 {eid}: 镜像文件 {mrel} 不存在")
            if policy == "same-key" and mirror.get("key") not in locales.get(mrel, {}):
                problems.append(f"名单条 {eid}: 镜像键 {mirror.get('key')} 在 {mrel} 不存在")
            if policy == "canonical-text" and mirror.get("from") == "en" \
                    and canon_key and canon_key not in locales.get(EN_LOCALE, {}):
                problems.append(f"名单条 {eid}: en 规范键 {canon_key} 不存在")
            if policy in ("canonical-each", "same-key"):
                for kfield in ("zh_key", "en_key"):
                    key = mirror.get(kfield)
                    if key and key not in locales.get(
                            ZH_LOCALE if kfield == "zh_key" else EN_LOCALE, {}):
                        problems.append(f"名单条 {eid}: {kfield} {key} 不存在")
            if policy == "literal":
                text = mirror.get("text")
                if not text:
                    problems.append(f"名单条 {eid}: literal 镜像缺 text")
                elif canon_key:
                    src = locales.get(mirror.get("from") == "en" and EN_LOCALE
                                      or ZH_LOCALE, {}).get(canon_key)
                    if src is not None and text not in src:
                        problems.append(
                            f"名单条 {eid}: literal 点名短语「{text}」不在规范现文案里(空 check)"
                        )
            if policy == "usage-shape":
                try:
                    re.compile(mirror.get("must_match", ""))
                except re.error as exc:
                    problems.append(f"名单条 {eid}: must_match 编译不了({exc})")
                if not mirror.get("anchor"):
                    problems.append(f"名单条 {eid}: usage-shape 缺 anchor")
                floor = mirror.get("min_hits", 1)
                if not isinstance(floor, int) or isinstance(floor, bool) or floor < 1:
                    problems.append(f"名单条 {eid}: min_hits 须 ≥1 的整数")
        if eid in seen_ids:
            problems.append(f"名单条 {eid}: id 重复")
        seen_ids.add(eid)
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="文案多落点同步门(名单见 ROSTER)")
    parser.add_argument("--root", default=str(REPO_ROOT), help="仓根(缺省=脚本上级)")
    args = parser.parse_args(argv)
    root = Path(args.root)
    schema_problems = validate_schema(root)
    failures = check(root)
    for problem in schema_problems:
        print(f"RED {problem}", file=sys.stderr)
    for failure in failures:
        print(f"RED {failure}")
    if schema_problems or failures:
        print(f"check_copy_sync: {len(schema_problems) + len(failures)} 处不同步 → 红")
        return 1
    print(f"check_copy_sync: {len(ROSTER)} 组文案落点全部同步 → 绿")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
