# contrast_scan.py — 对比度视觉门(票 #842,Critical;#859 扩两档 + 悬停)。
#
# 输入:frontend/dist(vite build 产物,先跑 `npm run build`)+ /api/* 夹具
# 拦截,不起后端。页面面 = 公开结果页(首屏空态 / 6 IP 结果 / 展开 1 行
# 判定/类别/证据行芯片全上屏,三态都扫;768 档另扫一次「N 个源过期」过期态
# 状态栏,追夹项 #861 评审 S-1)+ 设置供应商页 + 设置页清除确认框弹窗态
# (#886 修批 P2-2/#893 评审:点「清除」出确认框再扫,危险钮红实心/悬停
# 从此进门);深浅两套主题,
# 视口 1440 与 768 两档都全量跑(#859:768 档 #844 评审 P2-5 要求;
# 1440 档另跑悬停探针,见 hover_probe)。
# 混合批态(#1018 评审修批 P2-1,仅 1440 档、深浅各一次):一批同时有 IP、
# 域名、URL、哈希行——切到域名 · URL 视图扫「类型徽章」的静止 / 行悬停 /
# 行展开三态(旧夹具是纯 IP 批,本票新加的 --kind-* 徽章从没进过门,P2-1
# 即由此漏网:浅色轨徽章在行悬停 / 行展开底上不到 4.5:1)。展开态同时把
# 详情面板顶部类型徽章(修批改同种类强调色)带进门;截图留档
# assets/verification/1018-b1/(浅/深混合批 + 展开域名行)。
# /api/version 夹具为「有新版本」态(#863):VersionBanner 连同「立即更新」钮
# 上屏才量得到;横幅不在屏 exit 3(#864 评审 P1-1)。public-demo@1440 态
# (#865)把夹具切 public_demo=true,Layout 渲染演示站横幅 DemoBanner、不渲染
# VersionBanner,深浅各扫一次(含链接悬停)——#864 评审 P2-1 指出的盲区;
# 横幅文案「演示模式」不在屏 exit 3。
# /api/version 夹具为「有新版本」态(#863):VersionBanner 连同「立即更新」钮
# 上屏才量得到;横幅不在屏 exit 3(#864 评审 P1-1)。public-demo@1440 态
# (#865)把夹具切 public_demo=true,Layout 渲染演示站横幅 DemoBanner、不渲染
# VersionBanner,深浅各扫一次(含链接悬停)——#864 评审 P2-1 指出的盲区;
# 横幅文案「演示模式」不在屏 exit 3。
#
# 判定:对可见文本叶子算 WCAG 对比度(文字色 × 向上第一个不透明背景,
# alpha 逐层混合;元素与祖先 opacity 累乘后计量——修批 P2-4),阈值一律
# 4.5:1(本仓正文无 ≥18.66px bold 大字面,不按大字 3:1 放宽)。禁用控件
# (disabled/aria-disabled,WCAG 1.4.3 豁免面)不计失败,单独列出并打印
# 条数(修批 P2-4,不静默)。
#
# 几何(#859;#862 评审 P2-2 收窄):768 档在展开态断言三条——①判定格右缘
# ≤ 滚动容器右缘 + 1px;②|判定格右缘 − 标签格左缘| ≤ 1px(真「相接」,
# 不只是「不重叠」——旧断言② ≤ 标签格左缘挡不住标签格窄于 180px 时露缝);
# ③标签格右缘 ≤ 滚动容器右缘 + 1px;外加任一 rect 为 0(display:none)直接
# 判失败。定位走 ResultTable.tsx 冻结列类名(td[class*=...],
# sm:right-(--frozen-tag) = 判定格、sm:right-0 = 标签格)。截图先于断言拍
# (失败也留证),full_page 拍到折叠线下的展开面板(#862 S-5);
# 失败退出 4;截图留档 assets/verification/859-gate/(不入仓)。
#
# 自检(修批 P2-3):①每页注入一个已知低对比度的金丝雀节点(可见但极小),
# 探针没报出它 = 扫描面失效,退出 3;②展开态断言富证据行真在屏(6 行全展开
# + 恶意软件名可见),设置页断言供应商名可见,不满足退出 3;③悬停探针每轮
# 注入一个只在 :hover 时降对比的阳性对照钮(#862 评审 P2-1),没报出它 =
# 悬停探针失效,退出 3。通过行打印扫过的文本叶子数。
#
# 白名单:纯分隔符文本(: · | — / 与空白)。分隔符不是正文,不持语义,
# 豁免并逐条打印注明;除此之外任何命中都让本脚本退出 1。
#
# 输出列:页面 主题 文本 选择器 前景 背景 比值。
#
# CI:.github/workflows/ci.yml contrast job(#1225 起独立 job),build 后从 frontend job
# 下载 dist,单次调用脚本内部
# 跑完 1440 + 768 + 悬停(尾行报总时长,超 3 分钟在报告里给拆分建议,
# 不自行拆 job——#859 任务书)。
# 本机运行:python3 scripts/contrast_scan.py(dist 缺先建;chromium 路径
# 非标准时设 IP_RADAR_SCAN_CHROMIUM=<chrome 可执行文件>。#1124 第二刀起走
# Vibium 垫层:这个变量被忽略(垫层只告警),浏览器用 ~/.cache/vibium 下的
# Chrome for Testing)。
import ipaddress
import json
import os
import sys
import threading
import time
from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

REPO = Path(__file__).resolve().parents[1]
DIST = Path(os.environ.get("IP_RADAR_SCAN_DIST", REPO / "frontend" / "dist"))
PORT = int(os.environ.get("IP_RADAR_SCAN_PORT", "4177"))
THRESHOLD = 4.5

# T3(correct 第二刀,#1249/#1254-2):关系段等待串直接读 zh-CN.json,不再
# 手抄一份——「同一个句子两处等待串只改一处」这种错从此写不出来;调用形态
# (必须走 TEXT[...])由 check_copy_sync.py 的 usage-shape 名单钉住。
# 修批 P2-1(review-1271,#1274):locale 读取加兜底——文件缺/键缺时一句话退出,
# 不出 FileNotFoundError/KeyError 回溯(文案门红时 contrast job 不该死得没解释)。
_REQUIRED_KEYS = ("result.relations.status.off", "result.relations.status.nonePointHere",
                  "sources.keyType.banner", "sources.sub.url")
try:
    _text_raw: dict[str, str] = json.loads(
        (REPO / "frontend" / "src" / "i18n" / "locales" / "zh-CN.json").read_text(encoding="utf-8"))
except FileNotFoundError as e:
    sys.exit(f"contrast_scan: zh-CN.json 缺文件,等待串来源断了: {e}")
for _k in _REQUIRED_KEYS:
    if _k not in _text_raw:
        sys.exit(f"contrast_scan: zh-CN.json 缺键 {_k},等待串来源断了")
TEXT: dict[str, str] = _text_raw

# #1372:URL 页签已关闭态的就绪自检串同样从 locale 取(#1249 同型,不手抄)——
# 页头横幅渲染时 {type} 占位替换成页签名(sources.sub.url);调用形态
# (必须走 KEYTYPE_BANNER_URL)由 check_copy_sync.py 的 usage-shape 名单钉住。
KEYTYPE_BANNER_URL: str = _text_raw["sources.keyType.banner"].replace(
    "{type}", _text_raw["sources.sub.url"])

IPS = ["1.1.1.1", "5.9.0.1", "173.212.193.1", "8.8.8.8", "185.220.101.1", "205.185.112.1"]

# 纯分隔符白名单:仅由下列字符(含空白)组成的文本叶子
SEPARATOR_CHARS = set(":·|—/-– ")

# 修批 P2-3:每页注入一个已知低对比度的金丝雀节点(可见但极小),探针必须
# 报出它——没报出 = 探针/扫描面失效,退出 3。#777 on #f5f5f4 ≈ 4.11:1 < 4.5。
CANARY_TEXT = "canary"
CANARY_JS = """() => {
  document.getElementById('contrast-canary')?.remove();
  const d = document.createElement('div');
  d.id = 'contrast-canary';
  d.textContent = 'canary';
  d.style.cssText = 'position:fixed;bottom:26px;left:4px;font-size:6px;line-height:8px;background:#f5f5f4;color:#777;z-index:2147483647;';
  document.body.appendChild(d);
}"""

# P2-1(#862 评审):悬停探针自己的阳性对照——只在 :hover 时降对比的钮
# (白底黑字;:hover 后 color:#999 对白底 ≈ 2.85:1 < 4.5)。探针每轮必须
# 报出它(计入 hover_canary,不算失败),任一轮没报出 exit 3。
HOVER_CANARY_TEXT = "hover-canary"
HOVER_CANARY_JS = """() => {
  document.getElementById('hover-canary')?.remove();
  document.getElementById('hover-canary-style')?.remove();
  const st = document.createElement('style');
  st.id = 'hover-canary-style';
  st.textContent = '#hover-canary:hover { color:#999 !important; }';
  document.head.appendChild(st);
  const b = document.createElement('button');
  b.id = 'hover-canary';
  b.textContent = 'hover-canary';
  b.style.cssText = 'position:fixed;bottom:44px;left:4px;font-size:12px;background:#fff;color:#000;z-index:2147483647;';
  document.body.appendChild(b);
}"""

# ---- /api/* 夹具(形状对齐 backend ipdb/_types.LookupResult.to_dict)----

def _field(v, conf=100, alg="authority"):
    return {"value": v, "confidence": conf, "algorithm": alg, "sources": []}

# 富证据行:判定三色 + 原生类别 + CVE + 恶意软件名 + 厂商名都上屏,
# 让扫描门真见到这些芯片面(#842 第 2 项的验收面)。
RICH_DETAIL = {
    "ip": "185.220.101.1",
    "country": _field("Germany"), "city": _field("Falkenstein"),
    "city_zh": None, "location": None, "registration": None,
    "asn": _field(62041), "as_name": _field("VHOST LNS"),
    "as_org": None, "abuse_contact": None, "org_name": None,
    "ip_range": _field("185.220.101.0/24"), "is_isp": False,
    "classifications": {
        "c2_server": {
            "type": "c2_server", "verdict": "malicious", "detected": True,
            "confidence": 85, "algorithm": "voting", "corroborated": True,
            "reporter_total": 3, "verdict_conflict": False, "has_archive": True,
            "malware_names": ["cobaltstrike"],
            "details": [
                {"source": "threatfox", "verdict": "malicious", "reliability": 90,
                 "malware_name": "cobaltstrike", "native_confidence": "high",
                 "first_seen": "2026-11-01", "last_seen": "2026-12-01",
                 "comment": "C2 payload observed", "tags": ["c2"],
                 "native_categories": ["c2", "botnet"]},
                {"source": "honyport", "verdict": "malicious", "reliability": 80,
                 "native_confidence": None,
                 "extra": {"techniques": ["cmd:whoami"],
                           "user_agents": ["curl/8.0"], "total_events": 12,
                           "cves": ["CVE-2021-44228"]}},
            ],
            "sources": [],
        },
        "scanner": {
            "type": "scanner", "verdict": "suspicious", "detected": True,
            "confidence": 45, "algorithm": "logodds", "corroborated": False,
            "reporter_total": 1, "verdict_conflict": False, "has_archive": False,
            "malware_names": [],
            "details": [{"source": "ipsum", "verdict": "suspicious",
                         "reliability": 55, "native_categories": ["scan"],
                         "native_confidence": 3}],
            "sources": [],
        },
    },
    "attributes": {},
}

BENIGN_DETAIL = {
    "ip": "1.1.1.1",
    "country": _field("Australia"), "city": _field("Brisbane"),
    "city_zh": None, "location": None, "registration": None,
    "asn": _field(13335), "as_name": _field("CLOUDFLARENET"),
    "as_org": None, "abuse_contact": None, "org_name": None,
    "ip_range": _field("1.1.1.0/24"), "is_isp": False,
    "classifications": {
        "service": {
            "type": "service", "verdict": "benign", "detected": False,
            "confidence": 0, "algorithm": "authority", "corroborated": False,
            "reporter_total": 0, "verdict_conflict": False, "has_archive": False,
            "malware_names": [], "details": [], "sources": [],
        },
    },
    "attributes": {"service": [{"source": "cloudflare", "value": True,
                                "native_type": "cdn"}]},
}

PLAIN = {
    "ip": "8.8.8.8",
    "country": _field("United States"), "city": _field("Mountain View"),
    "city_zh": None, "location": None, "registration": None,
    "asn": _field(15169), "as_name": _field("GOOGLE"),
    "as_org": None, "abuse_contact": None, "org_name": None,
    "ip_range": _field("8.8.8.0/24"), "is_isp": False,
    "classifications": {}, "attributes": {},
}

def _plain(ip, country="United States", city="Mobile"):
    d = dict(PLAIN)
    d.update(ip=ip, country=_field(country), city=_field(city))
    return d

RESULTS = {
    "1.1.1.1": BENIGN_DETAIL,
    "185.220.101.1": RICH_DETAIL,
    "8.8.8.8": PLAIN,
    "5.9.0.1": _plain("5.9.0.1", "Germany", "Nuremberg"),
    "173.212.193.1": _plain("173.212.193.1", "Germany", "Falkenstein"),
    "205.185.112.1": _plain("205.185.112.1", "United States", "Las Vegas"),
}

# 混合批态夹具(#1018 评审修批 P2-1):IP + 域名 + URL + 哈希各一。域名行带
# 一组指控证据(判定芯片 + 标签芯片 + 展开面板的证据段全上屏),URL 行空
# 证据;哈希夹具自 #1045 起带 conclusion + retention,哈希面板进扫描面
# (顺带补上 H0 两句此前从未被扫的面)。形状 = api.ts ObservableResult
# (批量流行 result 键,key_type 判别)。
OBS_DOMAIN = {
    "key": "ransom.example.com", "key_type": "domain", "raw": "Ransom.Example.COM.",
    "error": None,
    "classifications": {
        "blacklist": {
            "type": "blacklist", "verdict": "malicious", "detected": True,
            "confidence": 80, "algorithm": "logodds", "corroborated": True,
            "reporter_total": 3, "verdict_conflict": False, "has_archive": False,
            "malware_names": ["Akira"],
            "details": [{"source": "threatfox", "verdict": "malicious",
                         "reliability": 0.9, "native_confidence": "high",
                         "first_seen": "2026-11-01", "last_seen": "2026-12-01",
                         "comment": "C2 domain observed", "tags": ["c2"],
                         "native_categories": ["c2"]}],
            "sources": [],
        },
    },
}
OBS_URL = {"key": "http://cdn.example.net/a.js", "key_type": "url",
           "raw": "HTTP://Cdn.Example.NET/a.js", "classifications": {}, "error": None}
OBS_HASH = {
    "key": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "key_type": "hash", "raw": "(sha256)",
    "conclusion": "malicious", "reporting_source_count": 2,
    # #1045 H4 顶层留档块(后端 _query.py retention_block):真有留档行才出键
    "retention": {"retained_sources": ["threatfox"], "first_seen": "2026-10-01 17:39:09",
                  "last_listed": "2026-12-11T04:10:00Z", "over_5y": True},
    "classifications": {
        "c2_server": {
            "type": "c2_server", "verdict": "malicious", "detected": True,
            "confidence": None, "algorithm": "none", "corroborated": False,
            "reporter_total": 0, "verdict_conflict": False, "has_archive": False,
            "malware_names": [], "sources": [],
            "details": [
                # 现在的行:源现在还列着,extra 里没有 retention 键,一个标记都不带
                {"source": "urlhaus", "verdict": "malicious", "reliability": 0.8,
                 "first_seen": "2026-12-01T00:00:00Z", "last_seen": "2026-12-10T00:00:00Z"},
                # 留档行(#1045 H4):over_5y 故意取 True,三句新文案才都上屏
                {"source": "threatfox", "verdict": "malicious", "reliability": 0.8,
                 "first_seen": "2026-10-01 17:39:09",
                 "extra": {"retention": {"retained": True, "first_seen": "2026-10-01 17:39:09",
                                          "last_listed": "2026-12-11T04:10:00Z",
                                          "rounds_listed": 412, "over_5y": True}}},
            ],
        },
    },
    "error": None,
}
MIXED_INPUTS = ["9.9.9.9", "ransom.example.com", "http://cdn.example.net/a.js", OBS_HASH["key"]]
MIXED_RESULTS = {
    "9.9.9.9": _plain("9.9.9.9", "United States", "New York"),
    "ransom.example.com": OBS_DOMAIN,
    "http://cdn.example.net/a.js": OBS_URL,
    OBS_HASH["key"]: OBS_HASH,
}

# 反查态夹具(#1033 K3):一组非 IP 行(域名 + URL,malware_names 含排除名
# unknown)供六态扫描。常量名避开 B1 的 OBS_DOMAIN / MIXED_INPUTS(合并避让,
# 任务书 §12);行的形状与 B1 的 OBS_DOMAIN 同一画法。
REV_CLASSIFICATION = {
    "type": "blacklist", "verdict": "malicious", "detected": True,
    "confidence": 80, "algorithm": "logodds", "corroborated": True,
    "reporter_total": 3, "verdict_conflict": False, "has_archive": False,
    "malware_names": ["Akira", "unknown"],
    "details": [{"source": "threatfox", "verdict": "malicious", "reliability": 0.9,
                 "first_seen": "2026-11-01", "last_seen": "2026-12-01",
                 "comment": "C2 domain observed", "tags": ["c2"],
                 "native_categories": ["c2"]}],
    "sources": [],
}
REV_DOMAIN_ROW = {
    "key": "ransom.example.com", "key_type": "domain", "raw": "Ransom.Example.COM.",
    "error": None,
    "classifications": {"blacklist": REV_CLASSIFICATION},
}
REV_URL_ROW = {
    "key": "http://cdn.example.net/a.js", "key_type": "url",
    "raw": "HTTP://Cdn.Example.NET/a.js", "error": None,
    "classifications": {"blacklist": REV_CLASSIFICATION},
}
REV_INPUTS = ["ransom.example.com", "http://cdn.example.net/a.js"]
REV_RESULTS = {
    "ransom.example.com": REV_DOMAIN_ROW,
    "http://cdn.example.net/a.js": REV_URL_ROW,
}

# 流夹具可切换(与 API_ROUTES 的过期 / 演示态同做法):main 在混合批态把
# inputs/results 换成 MIXED_*,扫完换回。handle_api 闭包读本字典。
STREAM_STATE = {"inputs": IPS, "results": RESULTS}

# 反查回应夹具(#1033 K3,形状 = backend/ipdb/_api_models.py ReverseLookupOut;
# 「值是 null 的键不出现在 JSON 里」,夹具也照此省键)。六态:ok / blocked /
# not_built / partial(含 psl_version.index_matches_current=false)/ 家族段展开 /
# 429(make_handle_api 按 REVERSE_STATE 回 429 信封)。
def _rev_item(kt, key, src):
    return {"key_type": kt, "key": key, "source": src, "last_seen": "2026-12-01"}

_REV_SOURCES = [
    {"source": "threatfox", "indexed": True, "count": 3},
    {"source": "urlhaus", "indexed": True, "count": 2},
]
REVERSE_OK_DOMAIN = {
    "mode": "registrable_domain", "group": {"name": "example.com"}, "status": "ok",
    "total": 53, "offset": 0, "limit": 50, "returned": 2,
    "items": [_rev_item("domain", "a.example.com", "threatfox"),
              _rev_item("url", "http://b.example.net/x.js", "urlhaus")],
    "sources": _REV_SOURCES,
    "psl_version": {"current": "2026-12-01", "index_matches_current": True},
}
REVERSE_OK_FAMILY = {
    "mode": "family", "group": {"name": "Akira"}, "status": "ok",
    "total": 2, "offset": 0, "limit": 50, "returned": 2,
    "items": [_rev_item("domain", "a.example.com", "threatfox"),
              _rev_item("url", "http://b.example.net/x.js", "urlhaus")],
    "sources": _REV_SOURCES,
}
REVERSE_BLOCKED_DOMAIN = {
    "mode": "registrable_domain", "group": {"name": "example.com"}, "status": "blocked",
    "total": 5319, "offset": 0, "limit": 50, "returned": 0,
    "items": [], "sources": [],
}
REVERSE_NOT_BUILT_DOMAIN = {
    "mode": "registrable_domain", "group": {"name": "example.com"}, "status": "not_built",
    "total": 0, "offset": 0, "limit": 50, "returned": 0,
    "items": [], "sources": [],
}
REVERSE_PARTIAL_DOMAIN = {
    "mode": "registrable_domain", "group": {"name": "example.com"}, "status": "partial",
    "total": 2, "offset": 0, "limit": 50, "returned": 1,
    "items": [_rev_item("domain", "a.example.com", "urlhaus")],
    "sources": [{"source": "threatfox", "indexed": False, "reason": "not_built"},
                {"source": "urlhaus", "indexed": True, "count": 1}],
    "psl_version": {"current": "2026-12-01", "index_matches_current": False},
}
REVERSE_STATES = {
    "ok": {"domain": REVERSE_OK_DOMAIN, "family": REVERSE_OK_FAMILY},
    "blocked": {"domain": REVERSE_BLOCKED_DOMAIN, "family": REVERSE_OK_FAMILY},
    "not_built": {"domain": REVERSE_NOT_BUILT_DOMAIN, "family": REVERSE_OK_FAMILY},
    "partial": {"domain": REVERSE_PARTIAL_DOMAIN, "family": REVERSE_OK_FAMILY},
    "family": {"domain": REVERSE_OK_DOMAIN, "family": REVERSE_OK_FAMILY},
}
REVERSE_STATE = {"name": "ok"}
DB_STATUS = {"last_updated": "2026-12-04T00:00:00Z", "total_records": 1234567,
             "scalar_records": 1100000, "threat_records": 120000,
             "asset_records": 14567, "is_stale": False, "warnings": [],
             "warming_up": False}
# 追加项(#861 评审 S-1,修批 #862):过期态夹具——DbStatusBar 新词
# 「N 个源过期(名单)」是 text-yellow-500,从 #842 起就不在门内。长名单抄
# review-report-861.md P1-1 里实证过 zh/en 都溢出的名字,盖住折行路径。
# 只替换 /api/db-status 单键(见 make_handle_api 闭包读 API_ROUTES),
# 不全局翻 is_stale,其余扫描的叶子基数不变。
DB_STATUS_STALE = {**DB_STATUS, "is_stale": True, "stale_source_count": 7,
                   "stale_sources": ["gaoyifan_china_operator_ip",
                                     "insightflare_asn_blocklist",
                                     "gorkemgun_sgb_blocklist",
                                     "blocklist_netua", "turris_greylist"]}
# 有新版本(#863 任务书第 1 项,P2-5/#862 评审):旧夹具 latest=None 时
# VersionBanner 不渲染,横幅静息/悬停色从没进过门(评审手算深色静息 3.77 /
# 悬停 2.54——那正是「立即更新」钮:text-white × bg-emerald-600/hover
# emerald-500,只在 self_update_enabled=True 时渲染,所以三处都要给足)。
# latest 高于 current + update_available=True 让横幅真上屏;summary/
# release_url 给非空值,截断的 summary 行与 changelog <a> 同扫。
# 口径注(P2-1/#864 评审):本夹具 = 自部署形态。演示站 public_demo=true 时
# Layout 渲染 DemoBanner、不渲染 VersionBanner(VersionBanner.tsx 无「仅
# self_update_enabled=false 时渲染」的分支,对它本夹具是超集);DemoBanner
# 由 #865 补 public-demo@1440 态进门。
VERSION = {"current": "contrast-scan-mock", "latest": "v9.9.9",
           "update_available": True, "summary": "contrast-scan-mock release notes",
           "release_url": "https://github.com/steponeerror/ip-radar/releases",
           "self_update_enabled": True, "public_demo": False}
# 演示站横幅态夹具(#865):public_demo=true 时 Layout 渲染 DemoBanner
# (Layout.tsx `demo && <DemoBanner />`)、不渲染 VersionBanner(`!demo`);
# self_update_enabled=False 对齐演示站形态(演示站不做容器内自更新)。
# 只替换 /api/version 单键,扫完切回(同过期态 DB_STATUS_STALE 做法)。
VERSION_DEMO = {**VERSION, "self_update_enabled": False, "public_demo": True}

# 设置供应商页夹具(对齐 ops_screenshot_common/probe_admin_shots 的形状)
CATALOG = {
    "zai-coding-cn": [
        {"id": "glm-5.3", "name": "GLM-5.3",
         "cost": {"input": 0.6, "output": 2.2, "cacheRead": 0.1, "cacheWrite": 0.6}},
        {"id": "glm-5.3-flash", "name": "GLM-5.3-Flash", "cost": None},
    ],
    "fake-prov": [{"id": "fake-7b", "name": "Fake 7B", "cost": None}],
}
CFG = {"model_health": "fake-prov/fake-7b", "model_discover": "zai-coding-cn/glm-5.3-flash",
       "api_keys": {"zai-coding-cn": {"configured": True, "tail4": "9988"},
                    "fake-prov": {"configured": False, "tail4": None}},
       "tool_keys": {"jina": {"configured": True, "tail4": "ee11"}},
       "catalog": CATALOG, "catalog_source": "dynamic"}

# 档案详情态夹具报告(spec report-content-spec.md 新格式段序;门含一道 FAIL,
# 红色失败行与门缺省展开态都进扫描面;#961 评审 S-14:夹具随修批后生成器
# 口径更新——失败档标题(P1-3 改法 A)/自动处理条目带主机与文件/没做的
# 检查人话句 + 原因原文尾注(P2-6)/人话耗时/月度准入「上限」)
OPS_REPORT_MD = """# 健康轮 12-05 19:00 — 失败。有门红:G_PROBE。

**结论:失败。** 有门红:G_PROBE。

## 自动处理了什么(2 条)

- blocklist.greensnow.co 的 greensnow.txt 打不开(503) → 已挂在工单 2026-10-24-item-0c36611898
- hosteons.com 的 hosteons.geofeed.txt 675 天没更新(最后 2025-01-29) → 已挂在工单 2026-12-04-item-acf3cb899c

## 这轮查了什么

- 147 个订阅地址:81 个有更新,59 个不带更新时间(判不了新旧),4 个要密钥,2 个长期没更新,1 个打不开。
- 锚巡检 33 个锚:全活,无冲突。

## 没做的检查

- SAME_START_AUDIT:同起点审计未开:IP_RADAR_SAME_START_AUDIT 未设;同起点盘点在开发机月轮腿按月跑,#1333。(原因原文:IP_RADAR_SAME_START_AUDIT 未设(缺省关;同起点盘点在开发机月轮腿按月跑,#1333)) — 08b-same-start-audit.json

## 成本

- 耗时 1 分 01 秒;¥0.0017;本月已花 ¥0.037(上限 ¥30)。

## 门

| 门 | 相位 | 结果 | 这轮实测 | 读取 |
|---|---|---|---|---|
| G_PROBE | PROBE | FAIL | urls_n=147 attempted=146(0.99<0.9) tsv_rows=147 flags=3 | 01-probe-summary.json、01-probe-freshness.tsv |
| G_VERIFY | VERIFY | PASS | flags=3 全分区(survivors=0 suppressed=3) | 01-probe-summary.json、02-verify-survivors.json |
| G_CLOSE | CLOSE | PASS | 信封单行 JSON 落 stdout 末行 | (stdout 轮次信封)、09-budget.json |

## 原始记录

## 概览

| 项 | 值 |
|---|---|
| 类型 | health(引擎 pipeline-v2 · 模型面 real) |
| 开始 | 2026-12-05T19:00:20Z |
| 用量 | in 8765 · out 689 · total 9454 · ¥0.00165925 |
| 月度准入 | 2026-12 已花 ¥0.03738339 / 上限 ¥30 / 投影 ¥0.08738339 |

## 相位

| 相位 | 状态 | 用时 |
|---|---|---|
| PROBE | done | 56 秒 |
"""

# 源管理页带证据索引的源证据索引态(#1002):4 个 category=threat 的带证据索引的源覆盖
# lagging / ok / unknown / not_built 全部四态(threatfox 主行出琥珀
# 「落后一轮」徽章;tweetfeed 老纪元无记录件——「等它下一次刷新」;
# ransomware_live 未建——「未建」),外加 1 个普通 IP 源对照(无 keys
# 键)。扫描时临时替换 API_ROUTES["/sources"],扫完立即复原 []。
def _src_info(name, keys=None, key_types=None):
    # key_types(#1372):源声明出哪几类非 IP 行;顶层数组,与后端
    # GET /api/sources 的约定一致(纯 IP 源没有这个键)。
    return {"name": name, "enabled": True, "category": "threat",
            "archetype": "offline", "fields": ["ip"], "reliability": 0.5,
            "authoritative_for": [], "classification_type": None,
            "url": None, "stale_days": None, "eval": None,
            "health": {"name": name, "loaded": True, "record_count": 10,
                       "covered_ips": 10,
                       "last_updated": "2026-12-11T06:00:00Z",
                       "is_stale": False, "error": None,
                       "content_age_h": 24.0, "observed_interval_h": 168.0,
                       "refresh_period_h": 168.0},
            **({"keys": keys} if keys is not None else {}),
            **({"key_types": list(key_types)} if key_types is not None else {})}


# URL 页签 + 类型已关闭态(#1372):两个声明 key_types 的源落到 URL 页签,
# /api/sources/key-types 夹具回 url:false → 页头中性横幅 + 页签「已关闭」
# 标记 + 开关关着的状态全部进对比度门。扫描时临时替换 API_ROUTES 的
# /sources 与 /sources/key-types,扫完立即复原(finally)。
SOURCES_URL_CLOSED = [
    _src_info("urlhaus", keys={
        "status": "ok", "epoch": 12,
        "built_at": "2026-12-11T06:00:00Z", "total": 412278,
        "counts": {"domain": 100000, "url": 300000, "hash": 12278}},
        key_types=("domain", "url")),
    _src_info("threatfox", keys={
        "status": "lagging", "epoch": 5,
        "built_at": "2026-12-11T06:00:00Z", "total": 130994,
        "counts": {"domain": 32632, "url": 21140, "hash": 77222}},
        key_types=("domain", "url", "hash")),
]

KEY_TYPES_URL_CLOSED = {
    "enabled": {"domain": True, "url": False, "hash": True}}

# 管理页 key-types 的缺省回包(三键全 true);URL 已关闭态扫完后赋回它——
# 扫描主循环是宽度 × 深浅共 4 轮,旧写法 finally 里 pop 掉缺省条目,后 3 轮
# 带证据索引的源扫描又拿到 {} 带着红色错误行(#1377 复审 P2)。
KEY_TYPES_DEFAULT = {"enabled": {"domain": True, "url": True, "hash": True}}

SOURCES_KEYED = [
    _src_info("threatfox", keys={
        "status": "lagging", "epoch": 5,
        "built_at": "2026-12-11T06:00:00Z", "total": 130994,
        "counts": {"domain": 32632, "url": 21140, "hash": 77222}}),
    _src_info("urlhaus", keys={
        "status": "ok", "epoch": 12,
        "built_at": "2026-12-11T06:00:00Z", "total": 412278,
        "counts": {"domain": 100000, "url": 300000, "hash": 12278}}),
    _src_info("tweetfeed", keys={
        "status": "unknown", "epoch": 5, "built_at": None,
        "total": None, "counts": None}),
    _src_info("ransomware_live", keys={
        "status": "not_built", "epoch": None, "built_at": None,
        "total": None, "counts": None}),
    _src_info("blocklist_netua"),
]

API_ROUTES = {  # 键 = /api 后的路径段(与 handle_api 的 path 口径一致)
    # 单键查询(#1033 K3:展开非 IP 行时面板会发 GET /api/lookup?q=,缺
    # 夹具会回 {}、面板读 resolver 崩掉整页)。related 空、resolver 恒未配
    # (切法一契约);result 不被面板消费(证据段用行自带数据),给最小形状。
    "/lookup": {"key": {"type": "domain", "value": "x", "raw": "x"},
                "result": {"key": "x", "key_type": "domain", "raw": "x",
                           "classifications": {}, "error": None},
                "related": [],
                "resolver": {"configured": False, "reachable": None}},
    "/db-status": DB_STATUS,
    "/version": VERSION,
    "/users/me": {"id": "u1", "email": "admin@ipradar.local"},
    "/sources": [],
    "/tasks": {"tasks": [], "batch": None},
    "/ops/agent-config": CFG,
    "/ops/precedents": {"precedents": []},
    "/ops/items": {"active": [], "items": []},
    "/ops/notify": {"enabled": False, "webhook_url": "", "channel": "lark",
                   "lark_app_id": "", "lark_secret": ""},
    "/eval/model": {"latest": None},
    # #1048 D4:详情面板「解析记录」段夹具(混合批展开态调 /api/lookup?q= 时
    # 命中):当前 / 历史两组、NXDOMAIN 文案、截断提示、底部小字都真进
    # 对比度门(此前桩空手,新表只靠复用已调校色类,门扫不到)。
    "/lookup": {
        "key": {"type": "domain", "value": "ransom.example.com", "raw": "ransom.example.com"},
        "result": {"key": "ransom.example.com", "key_type": "domain", "raw": "ransom.example.com",
                   "classifications": {}, "attributes": {}, "threat": {},
                   "error": None},
        "related": [],
        "related_objects": [],
        "resolver": {"configured": True, "reachable": True, "state": "ok",
                     "checked_at": "2026-12-11T07:00:00Z",
                     "next_round_at": "2026-12-12T08:10:00Z",
                     "index": {"state": "ready", "window_days": 30,
                               "names": 1, "entries": 4},
                     "last_round": None},
        "resolutions": {
            "name": "ransom.example.com", "state": "current",
            "last_round_at": "2026-12-11T07:20:00Z",
            "next_round_at": "2026-12-12T08:10:00Z",
            "window_days": 30, "total": 4, "history_total": 55,
            "records": [
                {"rtype": "CNAME", "value": "cdn.example", "rcode": 0,
                 "ttl": 300, "first_seen": "2026-12-11T07:15:00Z",
                 "last_seen": "2026-12-11T07:15:00Z", "observations": 2,
                 "current": True},
                {"rtype": "A", "value": "9.9.9.9", "rcode": 0, "ttl": 60,
                 "first_seen": "2026-12-11T07:15:01Z",
                 "last_seen": "2026-12-11T07:15:01Z", "observations": 1,
                 "current": True},
                {"rtype": "A", "value": "6.6.6.6", "rcode": 0, "ttl": 60,
                 "first_seen": "2026-12-10T07:15:00Z",
                 "last_seen": "2026-12-10T07:15:00Z", "observations": 3,
                 "current": False},
                {"rtype": "A", "value": None, "rcode": 3, "ttl": None,
                 "first_seen": "2026-12-10T07:15:01Z",
                 "last_seen": "2026-12-10T07:15:01Z", "observations": 1,
                 "current": False},
            ],
        },
    },
    "/admin/tokens": [],
    # P3-1(#1377 评审):管理页 key-types 状态缺省夹具——handle_api 的缺省
    # 分支 API_ROUTES.get(path, {}) 回 {},useKeyTypes 形状守卫会把其它管理页
    # 的扫描面带着红色错误行(加载失败)扫进对比度门;给三键全 true 的缺省
    # (已关闭态另有专门扫描点,临时替换同键,见 KEY_TYPES_URL_CLOSED)。
    "/sources/key-types": KEY_TYPES_DEFAULT,
    # #1055 R3:IP 详情面板「关系」段夹具(展开 185.220.101.1 行时命中)。
    # #1103 R4:本夹具只在 q 为 IP 时回(handle_api 按 q 分流);域名 / URL q
    # 走下面的 RELATED_DOMAIN —— 混合批展开态与反查六态点开的都是非 IP 行,
    # 组与对象类型要匹配,否则门扫的是假面。
    # 形状照 backend/ipdb/_api_models.py RelatedLookupOut;3 组 = IP 适用序:
    # resolved-by(off,测键 result.relations.status.off)、urls-at(ok,total=25 让「再看
    # 更多(还有 5 条)」按钮上屏过悬停探针)、family(ok 且 total=0,测
    # 键 result.relations.status.nonePointHere(#1246;等待串走 TEXT 键,T3)。
    "/lookup/related": {
        "key": {"type": "ipv4", "value": "185.220.101.1", "raw": "185.220.101.1"},
        "groups": [
            {"kind": "resolved-by", "status": "off", "source_kind": "dns",
             "returned": 0, "items": []},
            {"kind": "urls-at", "status": "ok", "source_kind": "revindex",
             "total": 25, "offset": 0, "limit": 20, "returned": 2,
             "items": [
                 {"direction": "in", "relation": "hosted-on", "source": "urlhaus",
                  "target": {"type": "url", "value": "http://185.220.101.1/stage2.bin"},
                  "last_seen": "2026-12-10"},
                 {"direction": "in", "relation": "hosted-on", "source": "threatfox",
                  "target": {"type": "url", "value": "http://185.220.101.1/dropper.exe"}},
             ]},
            {"kind": "family", "status": "ok", "source_kind": "revindex",
             "total": 0, "offset": 0, "limit": 20, "returned": 0, "items": []},
        ],
    },
    # 档案页改造第 1 步:报告列表态 + 报告详情态两态夹具(brief §C)。报告样本
    # 按 spec(report-content-spec.md)新格式段序手写(门含一道 FAIL,红色
    # 失败行/展开态进门);headline 两条 = 列表行结论句与旧包无结论(显 —)两路。
    "/ops/packages": {"packages": [
        {"name": "2026-12-05-1900-health.md", "size": 8192,
         "modified": "2026-12-05T19:00:20+00:00",
         "headline": "健康轮 12-05 19:00 — 失败。有门红:G_PROBE。"},
        {"name": "2026-10-20-discover-1030.md", "size": 4096,
         "modified": "2026-10-20T10:30:00+00:00", "headline": None},
    ]},
    "/ops/packages/2026-12-05-1900-health.md": {"text": OPS_REPORT_MD},
    "/ops/ledger": {"text": ""},
    # 档案页第 2 步·历史执行 T4:大表态夹具(结构化接口)。行面覆盖成功 /
    # 失败 / 预算拒跑 / 折叠组(同日同型启动失败 3 次)/ 断路器 / 内存峰值六路,
    # 与 OpsPage.test.tsx 样本断言同源口径;耗时列走 /ops/rounds/summary 第二批。
    "/ops/ledger/records": {
        "records": [
            {"line_no": 1, "raw": "| 2026-11-27 | 2026-11-27-0300-health | — | in=982 out=288 total=1270 cost=0.00029130 | pipeline-failed |",
             "date": "2026-11-27", "kind": "round_failed", "event": "round_failed", "round_type": "health",
             "round_id": "2026-11-27-0300-health", "start_hhmm": "0300", "model_label": "pipeline-real",
             "usage": {"in": "982", "out": "288", "total": "1270", "cost": "0.00029130"},
             "note_raw": "pipeline-failed:2026-11-27-0300-health error_code=model_face",
             "error_code": "model_face", "channel": "", "breaker_code": "",
             "consec": None, "threshold": None, "malformed": False, "extra_note": ""},
            {"line_no": 2, "raw": "| 2026-12-02 | spawn error_code=budget_monthly |",
             "date": "2026-12-02", "kind": "spawn_failed", "event": "spawn_error", "round_type": "health",
             "round_id": "", "start_hhmm": "", "model_label": "—", "usage": None,
             "note_raw": "spawn error_code=budget_monthly", "error_code": "budget_monthly",
             "channel": "", "breaker_code": "", "consec": None, "threshold": None,
             "malformed": False, "extra_note": ""},
            {"line_no": 3, "raw": "| 2026-12-02 | spawn error_code=infra |",
             "date": "2026-12-02", "kind": "spawn_failed", "event": "spawn_error", "round_type": "health",
             "round_id": "", "start_hhmm": "", "model_label": "—", "usage": None,
             "note_raw": "spawn error_code=infra", "error_code": "infra",
             "channel": "", "breaker_code": "", "consec": None, "threshold": None,
             "malformed": False, "extra_note": ""},
            {"line_no": 4, "raw": "| 2026-12-02 | spawn error_code=infra |",
             "date": "2026-12-02", "kind": "spawn_failed", "event": "spawn_error", "round_type": "health",
             "round_id": "", "start_hhmm": "", "model_label": "—", "usage": None,
             "note_raw": "spawn error_code=infra", "error_code": "infra",
             "channel": "", "breaker_code": "", "consec": None, "threshold": None,
             "malformed": False, "extra_note": ""},
            {"line_no": 5, "raw": "| 2026-12-03 | breaker_opened channel=web_read code=channel_auth consec=3(OPS_BREAKER_THRESHOLD=3) |",
             "date": "2026-12-03", "kind": "breaker", "event": "breaker_opened", "round_type": "",
             "round_id": "2026-12-03-0300-health", "start_hhmm": "", "model_label": "—", "usage": None,
             "note_raw": "breaker_opened channel=web_read code=channel_auth consec=3(OPS_BREAKER_THRESHOLD=3)",
             "error_code": "", "channel": "web_read", "breaker_code": "channel_auth",
             "consec": 3, "threshold": 3, "malformed": False, "extra_note": ""},
            {"line_no": 6, "raw": "| 2026-12-05 | 2026-12-05-1900-health | pipeline-real | in=8765 out=689 total=9454 cost=0.00165925 | tools=13 |",
             "date": "2026-12-05", "kind": "round_ok", "event": "round_ok", "round_type": "health",
             "round_id": "2026-12-05-1900-health", "start_hhmm": "1900", "model_label": "pipeline-real",
             "usage": {"in": "8765", "out": "689", "total": "9454", "cost": "0.00165925"},
             "note_raw": "tools=13", "error_code": "", "channel": "", "breaker_code": "",
             "consec": None, "threshold": None, "malformed": False, "extra_note": ""},
        ],
        "other_records": [
            {"line_no": 7, "raw": "| 2026-12-04 | mem_peak rss=1.2GB |",
             "date": "2026-12-04", "kind": "memory_peak", "event": "mem_peak", "round_type": "",
             "round_id": "", "start_hhmm": "", "model_label": "—", "usage": None,
             "note_raw": "mem_peak rss=1.2GB", "error_code": "", "channel": "",
             "breaker_code": "", "consec": None, "threshold": None,
             "malformed": False, "extra_note": ""},
        ],
        "fold_groups": [
            {"date": "2026-12-02", "round_type": "health", "count": 3,
             "line_nos": [2, 3, 4], "codes": {"budget_monthly": 1, "infra": 2}},
        ],
        "aggregates": {
            "by_month": {"2026-12": {
                "ok_by_type": {"health": 1}, "failed_by_code": {},
                "spawn_failed_by_code": {"budget_monthly": 1, "infra": 2},
                "cancelled": 0, "breaker_events": 1,
                "cost_ok": 0.00165925, "cost_failed": None, "cost_other": None,
                "cost_total": 0.00165925, "cost_missing_rows": 4,
                "usage_totals": {"in": 9747, "out": 977, "total": 10724}}},
            "by_day": {},
            "total": {
                "ok_by_type": {"health": 1}, "failed_by_code": {"model_face": 1},
                "spawn_failed_by_code": {"budget_monthly": 1, "infra": 2},
                "cancelled": 0, "breaker_events": 1,
                "cost_ok": 0.00165925, "cost_failed": 0.00029130, "cost_other": None,
                "cost_total": 0.00195055, "cost_missing_rows": 4,
                "usage_totals": {"in": 9747, "out": 977, "total": 10724}},
        },
        "n": 6,
    },
    "/ops/rounds/summary": {"rounds": {
        "2026-12-05-1900-health": {
            "steps_s": 61.3, "wall_s": 79.5, "model_calls": 12, "cost": 0.00165925,
            "status": "done", "stage": None, "error_code": None,
            "started_at": "2026-12-05T19:00:20+00:00", "updated_at": "2026-12-05T19:01:39+00:00",
            "has_budget": True,
            # 修批 S-12/P2-1:逐步时序与月度准入进细节态,门扫得到
            "steps": [{"name": "TRIAGE", "dur_ms": 12000}, {"name": "VERIFY", "dur_ms": 49300}],
            "monthly": {"spend": 0.04411439, "cap": 30},
        }}},
}

# 与 backend/ipdb/_stream.py 事件面同形:start/row/done(api.ts readStream 消费)。
# 行集读 STREAM_STATE(混合批态切夹具用)
def stream_body():
    inputs = STREAM_STATE["inputs"]
    results = STREAM_STATE["results"]
    lines = [json.dumps({"type": "start", "total": len(inputs)})]
    for idx, key in enumerate(inputs):
        lines.append(json.dumps({"type": "row", "idx": idx, "result": results[key]}))
    lines.append(json.dumps({"type": "done", "invalid_lines": 0,
                             "ipv6_unsupported": 0}))
    return "\n".join(lines) + "\n"

# #1103 R4:非 IP(域名 / URL)行的 /lookup/related 夹具 —— 三组覆盖 domain
# 适用序里的三种视觉面(subdomain-of ok 带条目 = 条目行 + 「写法算出」来源
# 标记;resolves-to off = 键 result.relations.status.off 空态,解析组 R2 阶段只回状态不回
# 条目,_related.py:243-250;family ok total=0 = 键 result.relations.status.nonePointHere(#1246)
# 诚实空态)。形状照 backend/ipdb/_related.py 的 domain 适用序。
RELATED_DOMAIN = {
    "key": {"type": "domain", "value": "ransom.example.com", "raw": "ransom.example.com"},
    "groups": [
        {"kind": "subdomain-of", "status": "ok", "source_kind": "derived",
         "total": 1, "offset": 0, "limit": 20, "returned": 1,
         "items": [
             {"direction": "out", "relation": "subdomain-of", "source": "psl",
              "target": {"type": "domain", "value": "example.com"},
              "last_seen": "2026-12-10"},
         ]},
        {"kind": "resolves-to", "status": "off", "source_kind": "dns",
         "returned": 0, "items": []},
        {"kind": "family", "status": "ok", "source_kind": "revindex",
         "total": 0, "offset": 0, "limit": 20, "returned": 0, "items": []},
    ],
}

# #1045 H4(评审 P0-2):哈希 q 的 /lookup/related 诚实空态——哈希键不进关系
# 索引,组形状照 RELATED_DOMAIN 的 family 组(ok total=0),前端渲染成
# 「同一家族的对象 · 0 +」再接键 result.relations.status.nonePointHere 的空态(#1246),而不是把
# 域名夹具的 subdomain-of 条目错画到哈希下面。
RELATED_HASH_EMPTY = {
    "groups": [
        {"kind": "family", "status": "ok", "source_kind": "revindex",
         "total": 0, "offset": 0, "limit": 20, "returned": 0, "items": []},
    ],
}

def _is_hash_q(q):
    # 判据照后端规范键口径:q 含 ":"(sha256:…)或 ≥32 位十六进制串 → 哈希。
    compact = q.split(":", 1)[1] if ":" in q else q
    return ":" in q or (len(compact) >= 32 and all(c in "0123456789abcdefABCDEF" for c in compact))

def _is_ip_text(q):
    # 够用的判别:扫描里 /lookup/related 的 q 只有 185.220.101.1(IP)与
    # 域名 / URL / 哈希键;用 ipaddress 免得手写 v4/v6 正则。
    try:
        ipaddress.ip_address(q)
        return True
    except ValueError:
        return False

def make_handle_api():
    def handle_api(route):
        url = route.request.url
        path = url.split("?")[0].split("/api", 1)[1]
        if path == "/events":
            # SSE 帧层空流:回 JSON 会让 EventSource 反复重连、组件树反复重挂
            return route.fulfill(content_type="text/event-stream", body="")
        if path == "/query/stream":
            return route.fulfill(content_type="application/x-ndjson",
                                 body=stream_body())
        # #1045 H4:/api/lookup 按 q 分流。哈希面板挂载时会拉 GET /api/lookup?q=<哈希>,
        # 域名形状的夹具(带 resolutions)对哈希面板的解析段无害(r.key_type !== "hash"
        # 守卫),但关系段(R4)读 related 会出空态 —— 判据照后端规范键口径:q 含 ":"
        # (sha256:…)或 ≥32 位十六进制串 → 哈希形状。其余照旧走域名夹具。
        if path == "/lookup":
            q = unquote(parse_qs(url.split("?", 1)[1] if "?" in url else "").get("q", [""])[0])
            if _is_hash_q(q):
                return route.fulfill(content_type="application/json",
                                     body=json.dumps({
                                         "key": {"type": "hash", "value": q, "raw": q},
                                         "result": OBS_HASH,
                                         "related": [],
                                         "related_objects": [],
                                         "resolver": {"configured": False, "reachable": None},
                                     }))
        # 反查(#1033 K3):按当前态回 200 / 429 信封(retry_after=60)
        if path in ("/lookup/by-family", "/lookup/by-domain"):
            name = REVERSE_STATE["name"]
            if name == "ratelimited":
                return route.fulfill(content_type="application/json", status=429,
                                     body=json.dumps({"error": {"code": "rate_limited",
                                                                "message": "slow down",
                                                                "retry_after": 60}}))
            kind = "domain" if path == "/lookup/by-domain" else "family"
            return route.fulfill(content_type="application/json",
                                 body=json.dumps(REVERSE_STATES[name][kind]))
        # #1103 R4:/lookup/related 按 q 分流 —— path 在上面已剥掉 query 串,
        # 这里从原始 URL 取回 q:IP q 回 R3 现夹具(API_ROUTES,扫描面不动),
        # 哈希 q 回 family ok total=0 诚实空态(#1045 H4 评审 P0-2:哈希键
        # 不进关系索引,不能吃域名夹具),其余(域名 / URL q)回 domain 组
        # 形状(组与对象类型匹配)。
        if path == "/lookup/related":
            q = parse_qs(urlparse(route.request.url).query).get("q", [""])[0]
            if _is_ip_text(q):
                body = API_ROUTES["/lookup/related"]
            elif _is_hash_q(q):
                body = RELATED_HASH_EMPTY
            else:
                body = RELATED_DOMAIN
            return route.fulfill(content_type="application/json",
                                 body=json.dumps(body))
        spec = API_ROUTES.get(path, {})
        return route.fulfill(content_type="application/json",
                             body=json.dumps(spec))
    return handle_api

# ---- 对比度探针(改自 docs/reviews/2026-12-04-ui-hig-audit/probe_contrast.py)----
PROBE = """() => {
  const cv = document.createElement('canvas'); cv.width = cv.height = 1;
  const cx = cv.getContext('2d', {willReadFrequently: true});
  const parse = (c) => { cx.clearRect(0,0,1,1); cx.fillStyle = '#000'; cx.fillStyle = c; cx.fillRect(0,0,1,1); const d = cx.getImageData(0,0,1,1).data; return [d[0], d[1], d[2], d[3]/255]; };
  const lum = ([r,g,b]) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v/12.92 : Math.pow((v+0.055)/1.055, 2.4); }; return 0.2126*f(r)+0.7152*f(g)+0.0722*f(b); };
  const ratio = (a, b) => { const la = lum(a), lb = lum(b); return (Math.max(la,lb)+0.05)/(Math.min(la,lb)+0.05); };
  const bgOf = (el) => {
    let layers = []; let e = el;
    while (e) { const [r,g,b,a] = parse(getComputedStyle(e).backgroundColor); if (a > 0) { layers.push([[r,g,b], a]); if (a >= 1) break; } e = e.parentElement; }
    if (layers.length === 0 || layers[layers.length-1][1] < 1) layers.push([[255,255,255], 1]);
    let [bg, _] = layers[layers.length-1];
    for (let i = layers.length-2; i >= 0; i--) { const [[r,g,b], a] = layers[i]; bg = [r*a+bg[0]*(1-a), g*a+bg[1]*(1-a), b*a+bg[2]*(1-a)]; }
    return bg;
  };
  // 修批 P2-4:累乘元素与祖先链的 opacity(可见度受整条链透明度影响),
  // 不再只看自身 opacity === '0'
  const opOf = (el) => { let op = 1; let e = el; while (e) { op *= parseFloat(getComputedStyle(e).opacity); if (op === 0) return 0; e = e.parentElement; } return op; };
  // WCAG 1.4.3 豁免面:禁用控件不计入门槛;单独收集、上层打印条数,不静默
  const isDisabled = (el) => el.closest('[disabled],[aria-disabled="true"]') !== null;
  const out = []; const dis = []; let leaves = 0;
  document.querySelectorAll('body *').forEach(el => {
    if (el.offsetParent === null && getComputedStyle(el).position !== 'fixed') return;
    const txt = [...el.childNodes].filter(n => n.nodeType === 3).map(n => n.textContent.trim()).join('');
    if (!txt) return;
    leaves++;
    const cs = getComputedStyle(el);
    if (cs.visibility === 'hidden' || cs.opacity === '0') return;
    const [r,g,b,a] = parse(cs.color); const bg = bgOf(el);
    const op = opOf(el); const fa = a * op;
    if (fa <= 0) return;
    const fg = [r*fa+bg[0]*(1-fa), g*fa+bg[1]*(1-fa), b*fa+bg[2]*(1-fa)];
    const cr = ratio(fg, bg);
    if (cr < 4.5) {
      const cls = String(el.className && el.className.baseVal !== undefined ? el.className.baseVal : el.className).trim().split(/\\s+/).slice(0, 4).join('.');
      const item = {text: txt.slice(0, 24), selector: el.tagName.toLowerCase() + (cls ? '.' + cls : ''),
                fg: cs.color, bg: `rgb(${bg.map(Math.round).join(',')})`, ratio: Math.round(cr*100)/100};
      if (isDisabled(el)) dis.push(item); else out.push(item);
    }
  });
  return {leaves, hits: out, disabled: dis};
}"""

def is_separator(text):
    return bool(text) and set(text) <= SEPARATOR_CHARS

# ---- 悬停探针(#859;票源 #858 评审定级点 C:14 处主按钮悬停底色只有手算没门)----
# S-2(#863,#862 评审):覆盖面从钮类扩到三类——排序表头(th[aria-sort],
# hover:text-emerald-400)、数据行(tbody tr,hover:bg-zinc-800/60 + 冻结列
# sm:group-hover:bg-zinc-900)、普通链接(a,含页脚 Desktop/GitHub 等真变色者);
# a 吸收旧 a.btn。悬停时颜色/背景真的会变的才量——只变下划线或几何的
# (hover:underline 类)无对比度读数可取,由调用方判「无色变」跳过并计数,
# 不静默。
HOVER_SEL = "button, [role=button], a, th[aria-sort], tbody tr"

# S-2(#863):悬停前后快照比对,没变 = 该元素悬停不改色,跳过不计读数。
# P2-2(#864 评审):快照与测量用同一目标集(自身直接文本 + 带文本后代 +
# svg,与 HOVER_JS 同口径)并带上 opacity——只看容器自身 color/背景时,
# 「容器不变、后代经 group-hover 变色」或「只变 opacity」的元素整片叶子
# 都被跳过、记成「悬停无色变」而静默变绿。
HOVER_STATE_JS = """(el) => {
  const txt = (n) => [...n.childNodes].filter(c => c.nodeType === 3).map(c => c.textContent.trim()).join('');
  const ts = []; if (txt(el)) ts.push(el);
  el.querySelectorAll('*').forEach(n => { if (txt(n)) ts.push(n); });
  el.querySelectorAll('svg').forEach(s => ts.push(s));
  if (!ts.length) ts.push(el);
  return ts.map(t => { const c = getComputedStyle(t); return c.color + '|' + c.backgroundColor + '|' + c.opacity; }).join(';');
}"""

# 禁用态判据:disabled/aria-disabled(WCAG 1.4.3 豁免面,与 PROBE 同口径)
# 加 opacity-40(#858 用的禁用视觉);命中跳过不计量,由调用方计数打印。
# 口径注(P2-3/#862 评审):opacity-40 只看元素自身类名、不查祖先链,比
# 正文探针宽(正文对「启用但淡」照量会红)——brief.md 指定的判据,非疏漏。
DISABLED_JS = """(el) => {
  const cls = String(el.className && el.className.baseVal !== undefined ? el.className.baseVal : el.className);
  return {
    disabled: el.closest('[disabled],[aria-disabled=\"true\"]') !== null,
    opacity40: /(^|\\s)opacity-40(\\s|$)/.test(cls),
  };
}"""

# 悬停态测量:color × effective background × 祖先链 opacity。parse/lum/ratio/
# bgOf/opOf 与 PROBE 内同算法(祖先 alpha 逐层合成、opacity 累乘,
# P2-3/#862 评审:此前漏 opOf,半透明钮读数偏乐观),两处勿单边改。
# 悬停过渡等 250ms 在调用方(S-4 注入 transition:none 后缩到 10ms)。
# S-3(#863,#862 评审):量「实际渲染文本/图标的叶子」而非容器自身——
# 按钮内独立的 <span>(自带 text-* 类)或 svg 图标(fill=currentColor)各有
# 各色,只量按钮自己的 color 会漏。目标集 = 自身直接文本节点 + 带直接文本
# 的后代 + 全部 svg(svg 无文本,按解析后的 currentColor 继承色计);
# 一个叶子都没有(纯图标容器且无 svg)才退回量自身。返回逐叶读数数组,
# 由调用方逐条判阈值——任何一片叶子不过线都算该元素悬停不过线。
HOVER_JS = """(el) => {
  const cv = document.createElement('canvas'); cv.width = cv.height = 1;
  const cx = cv.getContext('2d', {willReadFrequently: true});
  const parse = (c) => { cx.clearRect(0,0,1,1); cx.fillStyle = '#000'; cx.fillStyle = c; cx.fillRect(0,0,1,1); const d = cx.getImageData(0,0,1,1).data; return [d[0], d[1], d[2], d[3]/255]; };
  const lum = ([r,g,b]) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v/12.92 : Math.pow((v+0.055)/1.055, 2.4); }; return 0.2126*f(r)+0.7152*f(g)+0.0722*f(b); };
  const ratio = (a, b) => { const la = lum(a), lb = lum(b); return (Math.max(la,lb)+0.05)/(Math.min(la,lb)+0.05); };
  const bgOf = (el) => {
    let layers = []; let e = el;
    while (e) { const [r,g,b,a] = parse(getComputedStyle(e).backgroundColor); if (a > 0) { layers.push([[r,g,b], a]); if (a >= 1) break; } e = e.parentElement; }
    if (layers.length === 0 || layers[layers.length-1][1] < 1) layers.push([[255,255,255], 1]);
    let [bg, _] = layers[layers.length-1];
    for (let i = layers.length-2; i >= 0; i--) { const [[r,g,b], a] = layers[i]; bg = [r*a+bg[0]*(1-a), g*a+bg[1]*(1-a), b*a+bg[2]*(1-a)]; }
    return bg;
  };
  const opOf = (el) => { let op = 1; let e = el; while (e) { op *= parseFloat(getComputedStyle(e).opacity); if (op === 0) return 0; e = e.parentElement; } return op; };
  const op = opOf(el);
  if (op === 0) return null; // 全透明(祖先链 opacity 乘积 0)无读数,调用方按不可达跳过
  const directText = (n) => [...n.childNodes].filter(c => c.nodeType === 3).map(c => c.textContent.trim()).join('');
  const targets = [];
  if (directText(el)) targets.push(el);
  el.querySelectorAll('*').forEach(n => { if (directText(n)) targets.push(n); });
  // S-3(#863):svg 图标无文本节点,按解析后的 currentColor(继承色)计
  el.querySelectorAll('svg').forEach(s => targets.push(s));
  if (targets.length === 0) targets.push(el);
  const out = [];
  for (const t of targets) {
    const tcs = getComputedStyle(t);
    const [tr_, tg_, tb_, ta_] = parse(tcs.color);
    const tbg = bgOf(t);
    const top = opOf(t);
    if (top === 0) continue;
    const tfa = ta_ * top;
    const tfg = tfa < 1 ? [tr_*tfa+tbg[0]*(1-tfa), tg_*tfa+tbg[1]*(1-tfa), tb_*tfa+tbg[2]*(1-tfa)] : [tr_, tg_, tb_];
    const cls = String(t.className && t.className.baseVal !== undefined ? t.className.baseVal : t.className).trim().split(/\\s+/).slice(0, 4).join('.');
    out.push({text: (directText(t) || t.tagName.toLowerCase()).slice(0, 24),
              selector: t.tagName.toLowerCase() + (cls ? '.' + cls : ''),
              fg: tcs.color, bg: `rgb(${tbg.map(Math.round).join(',')})`,
              ratio: Math.round(ratio(tfg, tbg)*100)/100});
  }
  return out;
}"""

def hover_probe(page, page_name, theme):
    """逐个 hover 页面可点元素后量文字对有效背景,阈值同正文 4.5:1(#859)。
    S-2(#863):悬停前后取自身 color+backgroundColor 快照比对,没变的计
    「悬停无色变」跳过(只变下划线/几何的元素无读数可取)。跳过按原因
    分开计数返回,不静默。读数输出格式与正文一致。
    P2-1(#862 评审):每轮开头注入悬停阳性对照钮,报出与否由返回值交给调用方
    (任一轮没报出 exit 3)。异常分流:垫层的 TimeoutError = hover 不可达
    (遮挡/隐藏),计跳过;其它异常上抛,不吞成「跳过」。"""
    from _browser import TimeoutError as HoverTimeout

    rows, checked, canary_hits = [], 0, 0
    skipped = {"disabled": 0, "hidden": 0, "transparent": 0, "no_color_change": 0}
    page.evaluate(HOVER_CANARY_JS)
    # S-4(#862 评审):悬停前禁掉过渡动画,hover 后无需等 transition-colors
    # (150ms)走完,整门省约 20s;量完撤掉,不污染后续正文扫描
    page.add_style_tag(
        content="* { transition: none !important; }")
    locs = page.locator(HOVER_SEL)
    for i in range(locs.count()):
        loc = locs.nth(i)
        try:
            info = loc.evaluate(DISABLED_JS)
            if info["disabled"] or info["opacity40"]:
                skipped["disabled"] += 1
                continue
            before = loc.evaluate(HOVER_STATE_JS)
            loc.hover(timeout=3000)
            page.wait_for_timeout(10)  # S-4:transition 已禁,无需等过渡
            after = loc.evaluate(HOVER_STATE_JS)
            res = loc.evaluate(HOVER_JS)
        except HoverTimeout:
            skipped["hidden"] += 1  # 不可达:hover 被遮挡/元素不可稳定悬停
            continue
        if before == after:
            # S-2(#863):悬停不改自身色/底(如 hover:underline),无读数可取
            skipped["no_color_change"] += 1
            continue
        if not res:  # 全透明(null:祖先链 opacity 乘积 0)或叶子全被透明丢弃(空数组),无读数可取
            skipped["transparent"] += 1
            continue
        checked += 1
        # S-3(#863):逐叶判阈——任何一片叶子不过线都算该元素悬停不过线
        for leaf in res:
            if leaf["ratio"] < THRESHOLD:
                if leaf["text"] == HOVER_CANARY_TEXT:
                    # 阳性对照报出 = 悬停探针工作正常,计入自检,不计失败
                    canary_hits += 1
                else:
                    rows.append((page_name, theme, leaf))
    page.evaluate("""() => document.querySelectorAll('style').forEach(
        s => { if (s.textContent.includes('transition: none')) s.remove(); })""")
    return rows, checked, skipped, canary_hits > 0

# ---- 768 几何断言(#859;票源 #844 评审 P2-5)----
# 定位走 ResultTable.tsx 冻结列类名(#844 落地):判定格 td 带
# sm:right-(--frozen-tag),标签格 td 带 sm:sticky sm:right-0;滚动容器是
# 表格直接父级 div.overflow-auto(tbody.closest('div'))。
GEOMETRY_JS = """() => {
  const container = document.querySelector('tbody')?.closest('div');
  const verdict = document.querySelector('tbody td[class*=\"sm:right-(--frozen-tag)\"]');
  const tags = document.querySelector('tbody td[class*=\"sm:sticky\"][class*=\"sm:right-0\"]');
  if (!container || !verdict || !tags) return null;
  const cr = container.getBoundingClientRect();
  const vr = verdict.getBoundingClientRect();
  const tr = tags.getBoundingClientRect();
  return {
    containerRight: cr.right, verdictRight: vr.right, verdictWidth: vr.width,
    tagsLeft: tr.left, tagsRight: tr.right, tagsWidth: tr.width,
  };
}"""

def assert_768_geometry(page, theme):
    """三条 + 零 rect 防线(#862 评审 P2-2):①判定格右缘 ≤ 容器右缘 + 1px;
    ②|判定格右缘 − 标签格左缘| ≤ 1px(真相接,不只「不重叠」);
    ③标签格右缘 ≤ 容器右缘 + 1px;任一 rect 为 0(display:none)判失败。
    截图先于断言(失败也留证,full_page 拍到折叠线下的展开面板)。
    成功返回实测读数(尾行/通过行打印),失败退出 4。"""
    shot = REPO / "assets" / "verification" / "859-gate"
    shot.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(shot / f"768-{theme}-expanded.png"), full_page=True)
    g = page.evaluate(GEOMETRY_JS)
    if g is None:
        print("exit 4:768 几何断言失败(判定格/标签格/滚动容器没找到——"
              "ResultTable 冻结列类名变了,同步改 GEOMETRY_JS 的选择器)")
        return None
    zero = [k for k, v in g.items() if v <= 0]
    c1 = g["verdictRight"] <= g["containerRight"] + 1
    c2 = abs(g["verdictRight"] - g["tagsLeft"]) <= 1
    c3 = g["tagsRight"] <= g["containerRight"] + 1
    if zero or not (c1 and c2 and c3):
        print(f"exit 4:768 几何断言失败({theme}):容器右缘 {g['containerRight']:.1f}, "
              f"判定格右缘 {g['verdictRight']:.1f}/宽 {g['verdictWidth']:.1f}, "
              f"标签格 [{g['tagsLeft']:.1f}, {g['tagsRight']:.1f}]/宽 {g['tagsWidth']:.1f} "
              f"(断言① 判定格≤容器+1px = {c1};断言② 相接 |判定−标签|≤1px = {c2};"
              f"断言③ 标签格≤容器+1px = {c3};零 rect = {zero or '无'})")
        return None
    return g

def scan_page(page, page_name, theme):
    page.mouse.move(2, 2)
    page.wait_for_timeout(150)
    page.evaluate(CANARY_JS)
    res = page.evaluate(PROBE)
    rows, whitelisted, canary_hits = [], [], 0
    for h in res["hits"]:
        if h["text"] == CANARY_TEXT:
            # 金丝雀被报出 = 探针工作正常,计入自检,不计失败
            canary_hits += 1
            continue
        if is_separator(h["text"]):
            # 白名单:纯分隔符(: · | — /),非正文不持语义,列出不计数
            whitelisted.append((page_name, theme, h))
        else:
            rows.append((page_name, theme, h))
    return rows, whitelisted, [(page_name, theme, h) for h in res["disabled"]], res["leaves"], canary_hits

def fmt_row(page_name, theme, h):
    return (f"{page_name:22s} {theme:5s} 「{h['text']}」 {h['selector'][:60]:60s} "
            f"{h['fg']:22s} on {h['bg']:20s} {h['ratio']:.2f}:1")

def open_public(pw_browser, handle_api, theme, width: int = 1440):
    # width 缺省(P1-1/#862 评审):外部复用方 measure_legend_btn_854.py 按
    # 三参调用,不传 width;缺省 1440 与门内主用一致
    ctx = pw_browser.new_context(viewport={"width": width, "height": 900})
    ctx.add_init_script(
        f"localStorage.setItem('ipradar-theme','{theme}');"
        "localStorage.setItem('iplookup.locale','zh-CN')")
    page = ctx.new_page()
    page.route("**/api/**", handle_api)
    # 不等 networkidle(#961 同律,2026-12-11 K3 修批实测一次:首屏 goto 等
    # networkidle 45 秒超时):TaskProvider 的 /api/events 空流每 ~3 秒重连,
    # 与 networkidle 的静默窗相碰时永远等不到。就绪判据 = 查询框上屏
    # (SPA 挂载完成);各态自己的自检句/选择器照旧有界等待。
    page.goto("http://127.0.0.1:%d/" % PORT, wait_until="domcontentloaded",
              timeout=45000)
    page.wait_for_selector("#ips", timeout=45000)
    return ctx, page

def run_public_query(page, inputs=None):
    inputs = IPS if inputs is None else inputs
    page.fill("#ips", "\n".join(inputs))
    page.click("button[type=submit]")
    page.wait_for_selector("table tbody tr td", timeout=60000)
    for _ in range(60):
        if page.locator("tr[aria-busy=true]").count() == 0:
            break
        page.wait_for_timeout(500)
    page.wait_for_timeout(500)

def assert_public_expanded(page):
    # 修批 P2-3:展开态自检——富证据行真在屏,别把折叠页当展开态扫一遍静默绿
    n_rows = page.locator("tr[aria-expanded]").count()
    n_open = page.locator("tr[aria-expanded=true]").count()
    rich_visible = page.get_by_text("cobaltstrike").first.is_visible()
    if n_rows != len(IPS) or n_open != 1 or not rich_visible:
        print(f"exit 3:展开态自检失败(结果行 {n_rows},期望 {len(IPS)};展开行 {n_open},期望 1;"
              f"恶意软件名 cobaltstrike 可见 = {rich_visible})——扫描面失真,门结果不可信")
        return False
    # #1055 R3:关系段自检——IpDetailPanel 挂载即异步拉 /api/lookup/related,
    # 扫描抢跑在「读取中...」会把整个关系段漏扫;样本失效(夹具与渲染脱钩)则
    # 门静默变绿。有界等 5 秒,标题「关系」+ 两个样本内容都上屏才算就绪。
    from _browser import TimeoutError as RelTimeout
    try:
        # 修批 P2-5:显式查标题「关系」再等样本,别拿别的 h4 或别的段当就绪
        page.wait_for_text("关系", tag="h4", timeout=5000)
        page.wait_for_text(TEXT["result.relations.status.off"], timeout=5000)
        page.wait_for_text("http://185.220.101.1/stage2.bin", timeout=5000)
    except RelTimeout:
        print("exit 3:关系段自检失败(#1055:标题「关系」在屏但样本内容(键 result.relations.status.off)"
              "或 http://185.220.101.1/stage2.bin 未上屏)——/lookup/related 夹具与"
              "渲染脱钩,扫描面失真,门结果不可信")
        return False
    return True

def open_admin(pw_browser, handle_api, theme, width: int = 1440,
               admin_path: str = "/admin.html?tab=settings&sub=providers"):
    ctx = pw_browser.new_context(viewport={"width": width, "height": 900})
    ctx.add_init_script(
        f"localStorage.setItem('ipradar-theme','{theme}');"
        "localStorage.setItem('iplookup.locale','zh-CN')")
    page = ctx.new_page()
    page.route("**/api/**", handle_api)
    page.goto("http://127.0.0.1:%d%s" % (PORT, admin_path))
    page.wait_for_selector("[role=tab]")
    page.wait_for_timeout(700)
    # 修批 P2-3:自检——页面真渲染了才扫,别扫一张空壳(扫描面失真门不可信)
    body = page.inner_text("body")
    if admin_path.startswith("/admin.html?tab=ops"):
        if "健康轮" not in body:
            print("exit 3:档案列表态自检失败(夹具包 2026-12-05-1900-health 的"
                  "钟面/轮型「健康轮」不在屏)——页面未就绪,门结果不可信")
            return ctx, page, False
        return ctx, page, True
    if admin_path.startswith("/admin.html?tab=sources"):
        # #1002:源管理页就绪自检——夹具威胁组组头在屏(取数异步,有界轮询)
        for _ in range(20):
            if "威胁情报" in page.inner_text("body"):
                break
            page.wait_for_timeout(500)
        if "威胁情报" not in page.inner_text("body"):
            print("exit 3:源管理页自检失败(夹具威胁组「威胁情报」不在屏)"
                  "——页面未就绪,门结果不可信")
            return ctx, page, False
        return ctx, page, True
    if "fake-prov" not in body or "zai-coding-cn" not in body:
        print("exit 3:设置页自检失败(夹具供应商名 fake-prov / zai-coding-cn 不在屏)"
              "——页面未就绪,门结果不可信")
        return ctx, page, False
    return ctx, page, True

# 视口两档(#859):1440 = 原档;768 = #844 评审 P2-5 要求的窄屏档
VIEWPORTS = (1440, 768)

def main():
    from _browser import sync_playwright

    if not (DIST / "index.html").exists():
        print(f"frontend/dist 不存在({DIST}),先跑 `cd frontend && npm run build`")
        return 2
    handle_api = make_handle_api()
    handler = partial(SimpleHTTPRequestHandler, directory=str(DIST))
    # P2-4(#862 评审):真病因是并行 worktree 抢固定端口(#860 work-log:
    # 4177 被并行会话占用),旧「套接字未释放」注释不成立——HTTPServer
    # allow_reuse_address=1,顺序连跑不会 EADDRINUSE;重试也等不出一次
    # 约 50s 的并发门。显式设 IP_RADAR_SCAN_PORT 就照用(被占直接抛);
    # 没设就绑 0 号端口让内核分空闲口。模块级 PORT 缺省值不动:两个消费方
    # (measure_legend_btn_854 / tr_focus_evidence_843)按导入值自起服务。
    port = int(os.environ["IP_RADAR_SCAN_PORT"]) if "IP_RADAR_SCAN_PORT" in os.environ else 0
    httpd = HTTPServer(("127.0.0.1", port), handler)
    global PORT
    PORT = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    t0 = time.monotonic()
    all_rows, all_wl, all_dis, all_hover = [], [], [], []
    total_leaves, canary_ok, canary_fail, scans = 0, 0, 0, 0
    hover_checked, hover_canary_fail, hover_rounds = 0, 0, 0
    hover_skips = {"disabled": 0, "hidden": 0, "transparent": 0, "no_color_change": 0}
    geo_readings = []
    stale_scans = 0
    demo_scans = 0
    confirm_scans = 0
    archive_scans = 0
    reverse_scans = 0
    mixed_scans = 0
    hash_scans = 0
    keyed_scans = 0
    urlclosed_scans = 0
    try:
        with sync_playwright() as p:
            exe = os.environ.get("IP_RADAR_SCAN_CHROMIUM") or None
            browser = p.chromium.launch(executable_path=exe) if exe \
                else p.chromium.launch()

            def absorb(res):
                nonlocal all_rows, all_wl, all_dis
                nonlocal total_leaves, canary_ok, canary_fail, scans
                rows, wl, dis, leaves, canary = res
                all_rows += rows; all_wl += wl; all_dis += dis
                total_leaves += leaves; canary_ok += canary
                canary_fail += (canary == 0); scans += 1

            def hover(page, pname, theme):
                nonlocal all_hover, hover_checked, hover_canary_fail, hover_rounds
                hrows, hc, skips, hit = hover_probe(page, pname, theme)
                all_hover += hrows; hover_checked += hc
                for k, v in skips.items():
                    hover_skips[k] += v
                hover_rounds += 1
                if not hit:
                    hover_canary_fail += 1

            REV_SHOT = REPO / "assets" / "verification" / "1033-k3"

            def scan_reverse_state(page, name, theme, width):
                # #1033 K3 反查态一轮:切夹具 → 重查 → 展开域名行 → 按态点
                # 「查看」或家族名 chip → 自检这一态的特征文字在屏 → 扫描 +
                # 悬停 + 截图。自检不满足回 False(main 里 exit 3)。
                nonlocal reverse_scans
                REVERSE_STATE["name"] = name
                # 上一态展开过的行如果新查询里同序号行还在,ResultTable 的展开
                # 状态会带着旧面板进新一轮 → 先收掉,保证这轮从折叠态开始
                exp = page.locator("tbody tr[aria-expanded=true]")
                if exp.count() > 0:
                    exp.first.click()
                    page.wait_for_timeout(200)
                # 行集夹具换成非 IP 行(B1 混合批同做法),扫完换回
                STREAM_STATE["inputs"] = REV_INPUTS
                STREAM_STATE["results"] = REV_RESULTS
                run_public_query(page, REV_INPUTS)
                page.locator("tbody tr", has_text="ransom.example.com").first.click()
                page.wait_for_timeout(400)
                expect = {
                    "ok": ("查看", "再取一页"),
                    "blocked": ("查看", "多人共用的托管地址"),
                    "not_built": ("查看", "反查索引"),
                    "partial": ("查看", "公共后缀列表"),
                    "family": ("Akira", "同一家族名 Akira 下的其他查询对象"),
                    "ratelimited": ("查看", "查询太频繁"),
                }[name]
                page.get_by_role("button", name=expect[0]).first.click()
                page.wait_for_text(expect[1], timeout=8000)
                if name == "family" and page.locator("button", has_text="unknown").count() != 0:
                    print("exit 3:反查家族态自检失败(排除名单里的 unknown chip "
                          "变成了按钮)——扫描面失真,门结果不可信")
                    return False
                absorb(scan_page(page, f"public-reverse-{name}@{width}", theme))
                hover(page, f"public-reverse-{name}@{width}", theme)
                REV_SHOT.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(REV_SHOT / f"{name}-{theme}.png"))
                reverse_scans += 1
                REVERSE_STATE["name"] = "ok"
                STREAM_STATE["inputs"] = IPS
                STREAM_STATE["results"] = RESULTS
                return True

            for width in VIEWPORTS:
                for theme in ("light", "dark"):
                    ctx, page = open_public(browser, handle_api, theme, width)
                    # P1-1(#864 评审):横幅上屏自检。渲染链三道关(Layout 的
                    # warmGate && !demo、VersionBanner 的 update_available 与
                    # dismissed)任何一道变了,横幅就消失、门静默回到 #863 修前
                    # 的盲区——尾行只是数字变小,CI 不比基数。与过期态自检同做法。
                    from _browser import TimeoutError as BannerTimeout
                    try:
                        page.wait_for_text("立即更新", timeout=5000)
                    except BannerTimeout:
                        print(f"exit 3:VersionBanner 夹具自检失败({width}/{theme}:「立即更新」"
                              "不在屏)——扫描面失真,门结果不可信")
                        return 3
                    absorb(scan_page(page, f"public-initial@{width}", theme))
                    # 悬停探针只在 1440 档跑(#859):悬停配色与视口无关,
                    # 两档都跑只翻倍时长不加覆盖面;尾行单独报条数
                    if width == 1440:
                        hover(page, f"public-initial@{width}", theme)
                    run_public_query(page)
                    absorb(scan_page(page, f"public-results@{width}", theme))
                    if width == 1440:
                        hover(page, f"public-results@{width}", theme)
                    # 展开 1 行(富证据行),判定/类别/证据芯片上屏
                    page.locator("tbody tr", has_text="185.220.101.1").first.click()
                    page.wait_for_timeout(500)
                    if not assert_public_expanded(page):
                        return 3
                    absorb(scan_page(page, f"public-expanded@{width}", theme))
                    if width == 1440:
                        hover(page, f"public-expanded@{width}", theme)
                    if width == 1440:
                        # #1033 K3:反查六态,只 1440 档(悬停档),深浅各一次;
                        # 截图在 assets/verification/1033-k3/。自检不满足 exit 3。
                        # ratelimited 态会在页面里留下 60 秒冷却,必须排最后;
                        # 挪到前面后面的态会以超时失败(K3 修批 P2-9 写明)
                        for rev_name in ("ok", "blocked", "not_built", "partial",
                                         "family", "ratelimited"):
                            if not scan_reverse_state(page, rev_name, theme, width):
                                return 3
                    if width == 768:
                        # #859 + #862 评审 P2-2:三条几何 + 零 rect;截图在
                        # assert_768_geometry 内部先于断言拍(失败也留证)
                        geo = assert_768_geometry(page, theme)
                        if geo is None:
                            return 4
                        geo_readings.append((theme, geo))
                        # 追加项(#861 评审 S-1):过期态 DbStatusBar 黄字行,
                        # 只在 768 档跑(余量最紧、会发生折行的那档),深浅各一次。
                        # 自检「个源过期」在屏,不满足 exit 3;扫完立即切回夹具。
                        API_ROUTES["/db-status"] = DB_STATUS_STALE
                        # 不等 networkidle(#961 同律,理由见 open_public);就绪
                        # 判据走下面「个源过期」的有界轮询
                        page.reload(wait_until="domcontentloaded", timeout=45000)
                        # 自检「个源过期」在屏;有界轮询——状态栏文本是 reload 后
                        # 异步取数渲染的,旧写法立即读 body 偶发竞态(#1018 修批
                        # 实测一次:500ms 轮询一轮即出),与档案页就绪判据同做法
                        for _ in range(20):
                            if "个源过期" in page.inner_text("body"):
                                break
                            page.wait_for_timeout(500)
                        if "个源过期" not in page.inner_text("body"):
                            print("exit 3:过期态自检失败(db-status 夹具切到 STALE 后"
                                  "「个源过期」不在屏)——扫描面失真,门结果不可信")
                            API_ROUTES["/db-status"] = DB_STATUS
                            return 3
                        absorb(scan_page(page, f"public-stale@{width}", theme))
                        stale_scans += 1
                        API_ROUTES["/db-status"] = DB_STATUS
                    if width == 1440:
                        # #865(#864 评审 P2-1):演示站横幅态 DemoBanner,
                        # 只在 1440 档跑(悬停档,横幅链接 hover 色要量),
                        # 深浅各一次。自检 zh-CN 文案「演示模式」在屏(门钉
                        # zh-CN,同 VersionBanner / 过期态自检做法),不满足
                        # exit 3;扫完切回夹具。
                        API_ROUTES["/version"] = VERSION_DEMO
                        # 不等 networkidle(#961 同律,理由见 open_public);就绪
                        # 判据走下面「演示模式」的有界等待
                        page.reload(wait_until="domcontentloaded", timeout=45000)
                        try:
                            page.wait_for_text("演示模式", timeout=5000)
                        except BannerTimeout:
                            print(f"exit 3:演示横幅态自检失败({width}/{theme}:version 夹具切到 "
                                  "public_demo=true 后「演示模式」不在屏)——扫描面失真,门结果不可信")
                            API_ROUTES["/version"] = VERSION
                            return 3
                        absorb(scan_page(page, f"public-demo@{width}", theme))
                        hover(page, f"public-demo@{width}", theme)
                        demo_scans += 1
                        API_ROUTES["/version"] = VERSION
                    if width == 1440:
                        # #1018 评审修批 P2-1:混合批态(IP + 域名 + URL + 哈希),
                        # 只在 1440 档(悬停档)。切到域名 · URL 视图:静态扫标签 +
                        # 类型徽章,悬停探针量行悬停底上的徽章;再展开域名行,扫
                        # 行展开底 + 详情面板(面板顶部类型徽章同进门)。自检两道:
                        # 域名行在屏 / 面板「情报证据」在屏;截图留档 1018-b1。
                        STREAM_STATE["inputs"] = MIXED_INPUTS
                        STREAM_STATE["results"] = MIXED_RESULTS
                        run_public_query(page, MIXED_INPUTS)
                        tab = page.get_by_role("tab", name="域名 · URL 2")
                        if tab.count() == 0:
                            print("exit 3:混合批态自检失败(「域名 · URL 2」标签不在屏)——"
                                  "扫描面失真,门结果不可信")
                            STREAM_STATE["inputs"] = IPS
                            STREAM_STATE["results"] = RESULTS
                            return 3
                        tab.click()
                        page.wait_for_timeout(300)
                        if "ransom.example.com" not in page.inner_text("body"):
                            print("exit 3:混合批态自检失败(切到域名 · URL 视图后域名行不在屏)——"
                                  "扫描面失真,门结果不可信")
                            STREAM_STATE["inputs"] = IPS
                            STREAM_STATE["results"] = RESULTS
                            return 3
                        absorb(scan_page(page, f"public-mixed-domain@{width}", theme))
                        hover(page, f"public-mixed-domain@{width}", theme)
                        shot = REPO / "assets" / "verification" / "1018-b1"
                        shot.mkdir(parents=True, exist_ok=True)
                        page.locator("tbody tr", has_text="ransom.example.com").first.click()
                        page.wait_for_timeout(500)
                        if not page.get_by_text("情报证据").first.is_visible():
                            print("exit 3:混合批展开态自检失败(域名行展开后面板「情报证据」不在屏)——"
                                  "扫描面失真,门结果不可信")
                            STREAM_STATE["inputs"] = IPS
                            STREAM_STATE["results"] = RESULTS
                            return 3
                        # #1103 R4:关系段就绪自检 —— 非 IP 行展开后挂 RelationsSection,
                        # 异步拉 /api/lookup/related;抢跑在「读取中」会把整段漏扫
                        # (#1055 R3 assert_public_expanded 同律)。域名夹具的三种视觉面
                        # 样本都上屏才算就绪:example.com 条目(exact 匹配,别让行名
                        # ransom.example.com 的子串慷倫过)、off 空态、family 空态。
                        from _browser import TimeoutError as RelTimeout
                        try:
                            page.wait_for_text("关系", tag="h4", timeout=5000)
                            page.wait_for_text("example.com", exact=True, timeout=5000)
                            page.wait_for_text(TEXT["result.relations.status.off"], timeout=5000)
                            page.wait_for_text(TEXT["result.relations.status.nonePointHere"], timeout=5000)
                        except RelTimeout:
                            print("exit 3:混合批展开态关系段自检失败(#1103:标题「关系」在屏但 "
                                  "example.com 条目 / 键 result.relations.status.off / 键 result.relations.status.nonePointHere 未上屏)——"
                                  "/lookup/related 域名夹具与渲染脱钩,扫描面失真,门结果不可信")
                            STREAM_STATE["inputs"] = IPS
                            STREAM_STATE["results"] = RESULTS
                            return 3
                        page.screenshot(path=str(shot / f"{theme}-mixed-expanded.png"), full_page=True)
                        absorb(scan_page(page, f"public-mixed-expanded@{width}", theme))
                        hover(page, f"public-mixed-expanded@{width}", theme)
                        mixed_scans += 1
                        # #1045 H4:哈希行展开态,只在 1440 档(与混合批态同层),
                        # 深浅各一次;截图在 assets/verification/1045-h4/。自检四句:
                        # 本票三句新文案(留档 / 最近一次被列出 / 超过 5 年)+
                        # H0 一句(「N 个情报源举报」,夹具 reporting_source_count=2,
                        # 哈希面板此前从未进过扫描面);任何一句不在屏都 exit 3,
                        # 先把 STREAM_STATE 换回。
                        exp = page.locator("tbody tr[aria-expanded=true]")
                        if exp.count() > 0:
                            exp.first.click()
                            page.wait_for_timeout(200)
                        hash_tab = page.get_by_role("tab", name="文件哈希 1")
                        if hash_tab.count() == 0:
                            print("exit 3:混合批态自检失败(「文件哈希 1」标签不在屏)——"
                                  "扫描面失真,门结果不可信")
                            STREAM_STATE["inputs"] = IPS
                            STREAM_STATE["results"] = RESULTS
                            return 3
                        hash_tab.click()
                        page.wait_for_timeout(300)
                        if "e3b0c442" not in page.inner_text("body"):
                            print("exit 3:混合批态自检失败(切到文件哈希视图后哈希行不在屏)——"
                                  "扫描面失真,门结果不可信")
                            STREAM_STATE["inputs"] = IPS
                            STREAM_STATE["results"] = RESULTS
                            return 3
                        page.locator("tbody tr", has_text="e3b0c442").first.click()
                        # #1045 H4(评审 P0-2):哈希 q 的 /lookup/related 已分流成
                        # family ok total=0 诚实空态,等它上屏(不上屏说明分流没生效,
                        # 扫到的还是域名夹具错画出来的面)。
                        try:
                            page.wait_for_text(TEXT["result.relations.status.nonePointHere"], timeout=5000)
                        except BannerTimeout:
                            print("exit 3:哈希展开态自检失败(/lookup/related 诚实空态"
                                  "(键 result.relations.status.nonePointHere)不在屏)——扫描面失真，门结果不可信")
                            STREAM_STATE["inputs"] = IPS
                            STREAM_STATE["results"] = RESULTS
                            return 3
                        page.wait_for_timeout(500)
                        body_text = page.inner_text("body")
                        missing = [s for s in ("留档", "最近一次被列出", "超过 5 年",
                                               # #1045 H4(评审 P2-1):自检串从夹具取数,
                                               # 数字跟着夹具走;源码里没有阿拉伯数字
                                               # 字面量,源数闸不再需要说法级例外。
                                               f"{OBS_HASH['reporting_source_count']} 个情报源举报")
                                   if s not in body_text]
                        if missing:
                            print(f"exit 3:哈希展开态自检失败({width}/{theme}:"
                                  f"{'、'.join(missing)} 不在屏)——扫描面失真,门结果不可信")
                            STREAM_STATE["inputs"] = IPS
                            STREAM_STATE["results"] = RESULTS
                            return 3
                        shot = REPO / "assets" / "verification" / "1045-h4"
                        shot.mkdir(parents=True, exist_ok=True)
                        page.screenshot(path=str(shot / f"{theme}-hash-expanded.png"), full_page=True)
                        absorb(scan_page(page, f"public-hash-expanded@{width}", theme))
                        hover(page, f"public-hash-expanded@{width}", theme)
                        hash_scans += 1
                        STREAM_STATE["inputs"] = IPS
                        STREAM_STATE["results"] = RESULTS
                    ctx.close()
                    ctx, page, ok = open_admin(browser, handle_api, theme, width)
                    if not ok:
                        return 3
                    absorb(scan_page(page, f"settings-providers@{width}", theme))
                    if width == 1440:
                        hover(page, f"settings-providers@{width}", theme)
                    # #886 修批 P2-2(#893 评审):弹窗态——设置供应商页点「清除」
                    # 出确认框,危险钮 bg-red-500 + hover:bg-red-600 从此进门
                    # (悬停探针只 1440 档跑,悬停配色与视口无关)。自检问句在屏,
                    # 不满足 exit 3;扫完 Esc 收框(不真发 DELETE,夹具不动)。
                    page.get_by_role("button", name="清除").first.click()
                    try:
                        page.wait_for_text("确定清除", timeout=5000)
                    except BannerTimeout:
                        print(f"exit 3:清除确认框态自检失败({width}/{theme}:点「清除」后"
                              "问句「确定清除」不在屏)——扫描面失真,门结果不可信")
                        return 3
                    absorb(scan_page(page, f"settings-clear-confirm@{width}", theme))
                    confirm_scans += 1
                    if width == 1440:
                        hover(page, f"settings-clear-confirm@{width}", theme)
                    page.keyboard.press("Escape")
                    ctx.close()
                    # 源管理页带证据索引的源证据索引态(#1002):4 个带证据索引的源覆盖
                    # lagging / ok / unknown / not_built 四态 + 1 普通 IP
                    # 源对照。临时切 /sources 夹具,扫完立即复原 [];复原
                    # 收口走 finally(修批:原先 5 个提前 return 3 出口
                    # 各手工复原一次,容易漏)。
                    API_ROUTES["/sources"] = SOURCES_KEYED
                    ctx = None
                    try:
                        ctx, page, ok = open_admin(browser, handle_api, theme,
                                                   width, "/admin.html?tab=sources")
                        if not ok:
                            return 3
                        grp = page.get_by_role("button", name="威胁情报")
                        for _ in range(10):
                            if grp.count() > 0 and grp.first.is_visible():
                                break
                            page.wait_for_timeout(300)
                        if grp.count() == 0:
                            print("exit 3:源管理页自检失败(「威胁情报」组头不在屏)"
                                  "——扫描面失真,门结果不可信")
                            return 3
                        grp.first.click()
                        for _ in range(10):
                            body = page.inner_text("body")
                            if "threatfox" in body and "落后一轮" in body:
                                break
                            page.wait_for_timeout(500)
                        if "threatfox" not in page.inner_text("body") \
                                or "落后一轮" not in page.inner_text("body"):
                            print("exit 3:源管理页带证据索引的源态自检失败(展开威胁情报组后 "
                                  "threatfox 行或「落后一轮」徽章不在屏)——扫描面失真,"
                                  "门结果不可信")
                            return 3
                        res_row = scan_page(page, f"sources-keyed@{width}", theme)
                        absorb(res_row)
                        keyed_base_leaves = res_row[3]
                        if width == 1440:
                            hover(page, f"sources-keyed@{width}", theme)
                        # 依次展开四条带证据索引的源详情层,自检四态文字都在屏:
                        # 「证据索引」标签 / unknown 老纪元「等它下一次刷新」 /
                        # 未建「未建」 / threatfox 三型数字「32,632」(千分位)
                        for _n in ("threatfox", "urlhaus", "tweetfeed",
                                   "ransomware_live"):
                            page.get_by_role("button", name=f"展开 {_n} 详情").first.click()
                            page.wait_for_timeout(200)
                        for _ in range(10):
                            body = page.inner_text("body")
                            if all(s in body for s in ("证据索引", "等它下一次刷新",
                                                       "未建", "32,632")):
                                break
                            page.wait_for_timeout(500)
                        _missing = [s for s in ("证据索引", "等它下一次刷新", "未建",
                                                "32,632")
                                    if s not in page.inner_text("body")]
                        if _missing:
                            print(f"exit 3:源管理页详情层态自检失败(展开四条带证据索引的源后 "
                                  f"{'、'.join(_missing)} 不在屏)——扫描面失真,门结果不可信")
                            return 3
                        res_det = scan_page(page, f"sources-keyed-expanded@{width}", theme)
                        absorb(res_det)
                        if res_det[3] <= keyed_base_leaves:
                            print(f"exit 3:源管理页展开态叶子数({res_det[3]})未多于"
                                  f"未展开态({keyed_base_leaves})——详情层文字没进扫描面,"
                                  "门结果不可信")
                            return 3
                        if width == 1440:
                            hover(page, f"sources-keyed-expanded@{width}", theme)
                        keyed_scans += 2
                    finally:
                        API_ROUTES["/sources"] = []
                        if ctx is not None:
                            ctx.close()
                    # URL 页签 + 类型已关闭态(#1372):换 /sources 夹具(带
                    # key_types 声明的源)+ /sources/key-types 回 url:false,
                    # 深链进 URL 页签,就绪自检 = 中性横幅文字在屏(有界轮询)。
                    # 扫完双夹具复原走 finally。状态与上面的 keyed 态同机:
                    # 手工复原容易漏,所以夹具替换也收口在 finally。
                    API_ROUTES["/sources"] = SOURCES_URL_CLOSED
                    API_ROUTES["/sources/key-types"] = KEY_TYPES_URL_CLOSED
                    ctx = None
                    try:
                        ctx, page, ok = open_admin(browser, handle_api, theme,
                                                   width,
                                                   "/admin.html?tab=sources&sub=url")
                        if not ok:
                            return 3
                        # 就绪自检:关掉类型的页头横幅在屏(GET key-types 异步,
                        # 有界轮询;不在屏说明开关没加载,扫描面失真)
                        for _ in range(20):
                            if KEYTYPE_BANNER_URL in page.inner_text("body"):
                                break
                            page.wait_for_timeout(500)
                        if KEYTYPE_BANNER_URL not in page.inner_text("body"):
                            print(f"exit 3:URL 页签已关闭态自检失败({width}/{theme}:"
                                  "页头「URL查询已关闭」横幅不在屏)——扫描面失真,"
                                  "门结果不可信")
                            return 3
                        absorb(scan_page(page, f"sources-url-closed@{width}", theme))
                        urlclosed_scans += 1
                        if width == 1440:
                            hover(page, f"sources-url-closed@{width}", theme)
                    finally:
                        API_ROUTES["/sources"] = []
                        API_ROUTES["/sources/key-types"] = KEY_TYPES_DEFAULT
                        if ctx is not None:
                            ctx.close()
                    # 档案页改造第 1 步:报告列表态 + 报告详情态(brief §C)。
                    # 列表态自检「健康轮」在屏(open_admin 内);详情态走真路由
                    # ?report= 深链,自检三档结论句在屏。
                    ctx, page, ok = open_admin(browser, handle_api, theme, width,
                                               "/admin.html?tab=ops&sub=archive")
                    if not ok:
                        return 3
                    absorb(scan_page(page, f"ops-archive-list@{width}", theme))
                    archive_scans += 1
                    if width == 1440:
                        hover(page, f"ops-archive-list@{width}", theme)
                    # #961 修批实变(2026-12-07):goto 不再等 networkidle——
                    # TaskProvider 的 /api/events 空流每 ~3s 重连,500ms 静默窗
                    # 与重连节拍相碰时 networkidle 永不落(实测两发两中,与页面
                    # 内容无关);就绪判据走下方自检句(有界重试)。这个 networkidle
                    # 隐性退化为 flake,先修门再讲比对。
                    page.goto("http://127.0.0.1:%d/admin.html?tab=ops&sub=archive"
                              "&report=2026-12-05-1900-health.md" % PORT,
                              wait_until="domcontentloaded", timeout=45000)
                    for _ in range(20):
                        # 自检句随修批改失败档人话化(S-1):夹具报告(旧措辞落盘)
                        # 的结论句经前端 humanizeFailureConclusion 显「有 1 道门没过」
                        if "有 1 道门没过" in page.inner_text("body"):
                            break
                        page.wait_for_timeout(500)
                    if "有 1 道门没过" not in page.inner_text("body"):
                        print("exit 3:报告详情态自检失败(夹具报告失败档结论句不在屏)"
                              "——页面未就绪,门结果不可信")
                        ctx.close()
                        return 3
                    res_detail = scan_page(page, f"ops-archive-detail@{width}", theme)
                    absorb(res_detail)
                    detail_leaves = res_detail[3]
                    archive_scans += 1
                    if width == 1440:
                        hover(page, f"ops-archive-detail@{width}", theme)
                    # #961 跟进(2026-12-07):门行改整行折叠后,展开面板态单独扫。
                    # 夹具报告有门红 → 门行缺省展开;点第一行展开四块面板。
                    for _ in range(10):
                        if page.locator("button[aria-expanded]").first.is_visible():
                            break
                        page.wait_for_timeout(300)
                    page.locator("button[aria-expanded]").first.click()
                    for _ in range(10):
                        if "这一步在干嘛" in page.inner_text("body"):
                            break
                        page.wait_for_timeout(300)
                    if "这一步在干嘛" not in page.inner_text("body"):
                        print("exit 3:门展开面板态自检失败(点门行后面板四块不在屏)——门结果不可信")
                        ctx.close()
                        return 3
                    res_gate = scan_page(page, f"ops-archive-detail-gate@{width}", theme)
                    absorb(res_gate)
                    gate_leaves = res_gate[3]
                    archive_scans += 1
                    # S-9 修批:面板态自检第二道——「这一步在干嘛」在屏只证明面板渲染,
                    # 叶子数须真多于详情态,才证明面板文字进了扫描面
                    if gate_leaves <= detail_leaves:
                        print(f"exit 3:门面板态叶子数({gate_leaves})未多于详情态"
                              f"({detail_leaves})——面板文字没进扫描面,门结果不可信")
                        ctx.close()
                        return 3
                    # 档案页第 2 步·历史执行 T4:一轮一行大表态(真路由
                    # ?view=ledger)。自检句 = 折叠组人话「启动失败 3 次」
                    # (夹具折 3 条,zh 词表 ops.ledger.foldLabel;大表真渲染
                    # 才在屏,同上方就绪判据口径)。
                    page.goto("http://127.0.0.1:%d/admin.html?tab=ops&sub=archive"
                              "&view=ledger" % PORT,
                              wait_until="domcontentloaded", timeout=45000)
                    for _ in range(20):
                        if "启动失败 3 次" in page.inner_text("body"):
                            break
                        page.wait_for_timeout(500)
                    if "启动失败 3 次" not in page.inner_text("body"):
                        print("exit 3:历史执行大表态自检失败(折叠组人话不在屏)"
                              "——页面未就绪,门结果不可信")
                        ctx.close()
                        return 3
                    # S-12 修批:基态先扫存叶子数,再展开首行(最新 = round_ok 行,
                    # 夹具 /ops/packages 里带同名包 → 细节态里「查看报告」钮与
                    # 逐步用时/月度准入(修批 P2-1 新字段落进扫描面)都进门。
                    res_ledger = scan_page(page, f"ops-archive-ledger@{width}", theme)
                    absorb(res_ledger)
                    ledger_base_leaves = res_ledger[3]
                    archive_scans += 1
                    for _ in range(10):
                        if page.locator("tr[aria-expanded]").first.is_visible():
                            break
                        page.wait_for_timeout(300)
                    page.locator("tr[aria-expanded]").first.click()
                    for _ in range(10):
                        body_now = page.inner_text("body")
                        if "原始行" in body_now and "查看报告" in body_now:
                            break
                        page.wait_for_timeout(300)
                    body_now = page.inner_text("body")
                    if "原始行" not in body_now or "查看报告" not in body_now:
                        print("exit 3:历史执行细节态自检失败(展开行后原始行/查看报告不在屏)"
                              "——页面未就绪,门结果不可信")
                        ctx.close()
                        return 3
                    res_ledger_detail = scan_page(page, f"ops-archive-ledger-detail@{width}", theme)
                    absorb(res_ledger_detail)
                    archive_scans += 1
                    # S-9 同款第二道自检:叶子数须真多于基态,才证明细节文字进了扫描面
                    if res_ledger_detail[3] <= ledger_base_leaves:
                        print(f"exit 3:历史执行细节态叶子数({res_ledger_detail[3]})未多于"
                              f"基态({ledger_base_leaves})——细节文字没进扫描面,门结果不可信")
                        ctx.close()
                        return 3
                    if width == 1440:
                        hover(page, f"ops-archive-ledger@{width}", theme)
                    ctx.close()
            browser.close()
        print(f"反查态(#1033 K3):六态 × 深浅两档 = {reverse_scans} 次扫描,"
              f"截图在 assets/verification/1033-k3/")
    finally:
        httpd.shutdown()
        httpd.server_close()  # P2-4:补释放套接字,旧代码只 shutdown 不 close

    if canary_fail:
        print(f"exit 3:金丝雀自检失败({canary_fail}/{scans} 次扫描未报出金丝雀,"
              f"应每扫描至少命中一次)——探针失效,门结果不可信")
        return 3
    if hover_canary_fail:
        print(f"exit 3:悬停金丝雀自检失败({hover_canary_fail} 轮未报出 "
              f"hover-canary,应每轮至少命中一次)——悬停探针失效,门结果不可信")
        return 3
    if all_dis:
        print(f"禁用态豁免(disabled/aria-disabled,WCAG 1.4.3,修批 P2-4)共 {len(all_dis)} 条:")
        for page_name, theme, h in all_dis:
            print("  DIS", fmt_row(page_name, theme, h))
    if all_wl:
        print("白名单(纯分隔符,非正文豁免,票 #842):")
        for page_name, theme, h in all_wl:
            print("  WL", fmt_row(page_name, theme, h))
    if all_hover:
        print(f"\n悬停态对比度不足(<{THRESHOLD}:1,票 #859)共 {len(all_hover)} 条:")
        for page_name, theme, h in all_hover:
            print("  HOVER", fmt_row(page_name, theme, h))
    if all_rows:
        print(f"\n对比度不足(<{THRESHOLD}:1)共 {len(all_rows)} 条:")
        for page_name, theme, h in all_rows:
            print(" ", fmt_row(page_name, theme, h))
    if all_rows or all_hover:
        n = len(all_rows) + len(all_hover)
        print(f"\nexit 1:{n} 条(悬停 {len(all_hover)} + 正文 {len(all_rows)})低于 {THRESHOLD}:1")
        return 1
    elapsed = time.monotonic() - t0
    # S-1(#862 评审):通过也打印实测几何读数;768 几何条数按实跑计数
    for theme, g in geo_readings:
        print(f"768 几何读数({theme}):容器右缘 {g['containerRight']:.1f}, "
              f"判定格右缘 {g['verdictRight']:.1f}, "
              f"标签格 [{g['tagsLeft']:.1f}, {g['tagsRight']:.1f}]")
    print(f"对比度门通过:六态 × 深浅 × {VIEWPORTS[0]}/{VIEWPORTS[1]} 两档 = {scans} 次扫描"
          f"(含过期态 {stale_scans} 次,仅 768 档;演示横幅态 {demo_scans} 次,仅 1440 档;"
          f"清除确认框态 {confirm_scans} 次,#886 修批 P2-2;档案列表 / 详情 / 门面板 / 历史执行大表与细节态 {archive_scans} 次,档案页第 1、2 步;"
          f"混合批域名 · URL 视图静止 / 行悬停 / 行展开态 {mixed_scans} 主题 × 2 次扫描,仅 1440 档,#1018 修批 P2-1;"
          f"哈希行展开态 {hash_scans} 主题 × 2 次扫描,仅 1440 档,#1045 H4;"
          f"源管理页带证据索引的源静止 / 详情展开态 {keyed_scans} 次,#1002;"
          f"URL 页签类型已关闭态 {urlclosed_scans} 次,#1372)、"
          f"{total_leaves} 个文本叶子;悬停 {hover_checked} 个元素(仅 1440 档,含各轮金丝雀钮;"
          f"跳过 {sum(hover_skips.values())} 条:禁用 {hover_skips['disabled']} / "
          f"不可达 {hover_skips['hidden']} / 全透明 {hover_skips['transparent']} / "
          f"悬停无色变 {hover_skips['no_color_change']});"
          f"768 几何 3 条 × {len(geo_readings)} 主题全过;"
          f"金丝雀自检 {canary_ok}/{scans} 全报出;悬停金丝雀 {hover_rounds} 轮全报出;"
          f"禁用态豁免 {len(all_dis)} 条;白名单豁免 {len(all_wl)} 条纯分隔符;"
          f"总时长 {elapsed:.0f}s;0 条 <{THRESHOLD}:1")
    return 0

if __name__ == "__main__":
    sys.exit(main())
