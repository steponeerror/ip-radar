"""SI-CERT malware sha256 feed — Source subclass (plain txt, hash rows only).

SI-CERT(斯洛文尼亚国家 CERT,Urban "Jurgis" 已确认口径见档案)的 MISP
滚动导出:单列 sha256 明细,无头注、无时间戳、无类别列
(https://www.cert.si/misp/sha256/list.txt)。2026-12-20 实测样本
(dev/certsi_sha256_1498.txt,114,985 字节,md5
34d17894b9c978bf697827ba6c5236a1)计 1,769 行,全部恰为 64 位小写 hex,
非 hex / 非法长度行 0,26 个值出现多行(滚动导出内容位移的伴生现象,
不预合并:一行 = 一条证据,netapi_domains 同规)。新鲜度证据:与
#1011 抓样(2026-12-09,1,765 行)及档案复测(2026-12-19,1,768 行)
相比行数与内容持续变化——文件内无时间戳,活性靠跨日内容变化口径
(2026-12-20 档案/工单记录)。

键面:只有 sha256 文件哈希(每行恰一键)。`key_types = ("hash",)` +
`ip_rows = False`:本源没有 IP 行,证据只进键库(`harvest_keys()`),
接入关独占率探针只认 IP,评不了(档案 `--keyed-overlap` 2026-12-19:
sha256 独占 300/300 = 100.0%,池已覆盖 0/300;按 #1493 评审 P2-1 教训,
加源前后对比读数在「不含本源」的池上另量,见 PR 正文)。

判定与分类:每行即一条恶意软件样本指控 → classification_type
`malware`、verdict `malicious`(词表注释:malware = malware sample /
payload,与工单 #1498 决定一致)。上游无类别列 → 无逐源映射表、
无 native_categories;无时间列 → 不写时间槽(衰减按缺 first_seen
factor 1.0 跳过,_logodds 口径)。

许可:原文未取得(cert.si/misp/ 三轮 403,首页无条款段;查过的页面
见档案)。所有者 2026-12-20 裁「直接加」,口径同 #1457
(sgitf_ai_agents);PR 正文写明。

出处:工单 #1498(Part of #1431 发现轮裁决 §十 Q15);档案 docs 仓
reports/2026-12-19-1431-discover-runs/hash/dossiers/certsi_hashes.md。
"""
import logging
import re
from collections import Counter

from .._source_base import Source
from .._evidence import Evidence
from .._keys import normalize_hash

logger = logging.getLogger(__name__)

# 形状探针 / 逐行口径:恰 64 位 hex(上游滚动导出全量实测即此形状;
# 其他长度由 normalize_hash 按长度定算法后与 sha256 声明不符丢掉,
# 这里先给出本源数据面的探针谓词)。
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class CertsiHashesSource(Source):
    name = "certsi_hashes"
    # #1622 数据许可声明(手册源表:许可原文未取得,2026-12-18 所有者裁直接加;
    # #1457 ③ 同口径:不发邮件不下线,无在途确认,值仅作状态标记)
    data_license = "unknown"
    attribution = {"name": "SI-CERT", "url": "https://www.cert.si"}
    category = "threat"
    fields = ("is_malicious",)
    classification_type = "malware"     # 每行 = 恶意软件样本指控(#1498 决定)
    verdict = "malicious"
    url = "https://www.cert.si/misp/sha256/list.txt"
    filename = "certsi_hashes.txt"
    stale_days = 3              # MISP 导出滚动再生(#1498 决定,同 #1011 口径)
    # 国家 CERT 出品(档案 rubric quality 4 的推荐值;四个声明值专列
    # PR 待所有者点头)。
    reliability = 0.9
    has_keys = True
    ip_rows = False             # 纯哈希键源,无 IP 行(#1498 决定)
    key_types = ("hash",)
    # publisher 不声明:本家只有这一个源,声明了会撞「publisher 只有它
    # 自己一个源在用」的启动守卫(_registry._apply_publishers,#1059;
    # aprensec_malware 先例);无同家第二面,SAME_OPERATOR_META 无登记。
    authoritative_for = ()
    provenance_tier = "A"       # 国家 CERT 一手 MISP 导出,非转载聚合——
                                # 待所有者点头(PR 四值节)
    honeypot_methodology = False    # 无蜜罐基础设施
    # 无 IP 行 → 载入期基础设施地址过滤无事可滤(netapi_domains 先例)。
    infra_noise_filter = False
    derived = False

    def validate_content(self, text: str) -> str | None:
        """#1164 形状守卫:首条非空行必须恰为 64 位 hex(本源数据面 =
        单列 sha256 明细;403 错误页 / 停运公告页都不会命中)。先自判、
        最后 super()(理由串由本源钉,测试钉的是本源理由串)。"""
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            if _SHA256_RE.match(line):
                return super().validate_content(text)
            break
        return (f"{self.name}: no sha256-shaped row in response "
                "(likely an error page; existing data file kept)")

    def harvest(self):
        """No IP rows: evidence reaches the query path exclusively through
        ``harvest_keys()`` (ip_rows=False, #1498)。"""
        return iter(())

    def _row_evidence(self) -> Evidence:
        """一行 → Evidence(唯一定义点;上游单列哈希,没有类别 / 家族 /
        时间列可路由——分类与判定是源级常量,时间槽不写,衰减按缺
        first_seen factor 1.0 跳过;无 extra 可带,证据即整份指控)。"""
        return Evidence(
            classification_type="malware",
            verdict="malicious",
        )

    def harvest_keys(self):
        """每行产 (规范 sha256 键, Evidence) 一份。该跳的行只计数不抛
        ——收集证据索引先于 IP 重建跑(_strkeys.rebuild_with_keys),
        这里一抛整轮刷新跟着失败。长度不是 64 位:normalize_hash 按长度
        定出的算法与声明 sha256 不符 → 丢(宁少算,threatfox /
        tweetfeed 同规);非 hex → 归一拒收。重复行不预合并:滚动导出
        的重复值 = 同键多条证据,一行占一条库记录(netapi_domains
        同规)。跑完发一条聚合 INFO(行数 / 接受 / 拒绝 / 前三名原因;
        字段名 dropped 同 threatfox #1198 口径)。"""
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rows += 1
                canonical = normalize_hash(line)
                if canonical is None:
                    reasons["hash-rejected"] += 1
                    continue
                if not canonical.startswith("sha256:"):
                    reasons["hash-length"] += 1
                    continue
                accepted += 1
                yield canonical, self._row_evidence()
        logger.info(
            "certsi_hashes keys harvest: rows=%d accepted=%d dropped=%d "
            "top=%s", rows, accepted, rows - accepted,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
