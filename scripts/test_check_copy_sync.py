#!/usr/bin/env python3
"""test_check_copy_sync.py — 文案多落点同步门自身的单测。

① 名单 schema 校验(全绿仓上 validate_schema 应零问题;坏名单应逐条点名);
② 对真仓跑一遍 check 应绿(红即真仓已漂,不许静默);
③ fixture 红:PR #1249 首轮形状(zh 改、contrast 等待串没跟)+ review-1254
   P1 的两个空 check 形状(digestEmptyHint 删掉按钮点名;声明改写注释没跟);
④ review-1254 P2-3:名单 × 每条镜像的参数化漂移矩阵——从真仓拷夹具,删掉
   那条镜像的证据,断言红且点名那个镜像(每个策略至少被自己的红测试钉住)。

跑法: /home/huxiao/dev/pi-ip-lookup-tool/backend/.venv/bin/python -m pytest scripts/test_check_copy_sync.py -q
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("check_copy_sync", SCRIPTS / "check_copy_sync.py")
ccs = importlib.util.module_from_spec(_spec)
sys.modules["check_copy_sync"] = ccs
_spec.loader.exec_module(ccs)

REPO_ROOT = SCRIPTS.parent
ZH = REPO_ROOT / "frontend/src/i18n/locales/zh-CN.json"
EN = REPO_ROOT / "frontend/src/i18n/locales/en.json"


# ---------- ① schema ----------

def test_roster_schema_clean_on_real_repo():
    assert ccs.validate_schema(REPO_ROOT) == []
    assert len(ccs.ROSTER) >= 6  # 近 7 天四组 + review-1254 P2-7 两组


def test_roster_schema_rejects_unknown_policy_and_missing_why():
    bad = [
        {"id": "x1", "why": "没写 PR 号",
         "canonical": {"path": ccs.ZH_LOCALE, "key": "csvExport.truncatedLines"},
         "mirrors": []},
        {"id": "x2", "why": "#991 测试",
         "canonical": {"path": ccs.ZH_LOCALE, "key": "csvExport.truncatedLines"},
         "mirrors": [{"path": ccs.EN_LOCALE, "policy": "bogus", "key": "k"}]},
    ]
    problems = ccs.validate_schema(REPO_ROOT, bad)
    assert any("PR 号" in p for p in problems)
    assert any("未知策略" in p for p in problems)
    assert any("id 重复" in p for p in ccs.validate_schema(REPO_ROOT, bad + [bad[0]]))


def test_roster_schema_rejects_missing_canonical_key_and_files():
    bad = [{"id": "x", "why": "#999 演练",
            "canonical": {"path": ccs.ZH_LOCALE, "key": "no.such.key"},
            "mirrors": [
                {"path": "no/such/file.md", "policy": "canonical-text"},
                {"path": ccs.EN_LOCALE, "policy": "same-key", "key": "no.such.key"},
            ]}]
    problems = ccs.validate_schema(REPO_ROOT, bad)
    assert any("不存在" in p for p in problems)
    assert sum("镜像文件" in p for p in problems) == 1
    assert sum("镜像键" in p for p in problems) == 1


def test_roster_schema_rejects_bad_regex_and_empty_literal():
    bad = [{"id": "x", "why": "#999 演练",
            "canonical": {"path": ccs.ZH_LOCALE, "key": "csvExport.truncatedLines"},
            "mirrors": [
                {"path": "frontend/src/LookupView.tsx", "policy": "usage-shape",
                 "anchor": "csvExport.truncatedLines", "must_match": "truncated(?("},
                {"path": "scripts/contrast_scan.py", "policy": "literal", "text": ""},
            ]}]
    problems = ccs.validate_schema(REPO_ROOT, bad)
    assert any("编译不了" in p for p in problems)
    assert any("缺 text" in p for p in problems)


def test_roster_schema_rejects_p1_empty_check():
    """review-1254 P1:literal 点名短语不在规范现文案里 = 空 check,schema 就红。"""
    bad = [{"id": "x", "why": "#999 演练",
            "canonical": {"path": ccs.ZH_LOCALE, "key": "csvExport.truncatedLines"},
            "mirrors": [{"path": "scripts/contrast_scan.py", "policy": "literal",
                         "text": "这句话不在文案里"}]}]
    assert any("空 check" in p for p in ccs.validate_schema(REPO_ROOT, bad))


# ---------- ② 真仓绿 ----------

def test_real_repo_green():
    assert ccs.check(REPO_ROOT) == []


# ---------- ③ fixture 红 ----------

def _minimal_repo(tmp_path: Path) -> Path:
    """最小夹具:双语 locale + contrast 等待串 + 测试断言 + 双语手册。"""
    root = tmp_path / "repo"
    for d in ("frontend/src/i18n/locales", "scripts",
              "frontend/src/components/__tests__",
              "frontend/src/pages/__tests__", "backend/tests/core", "doc"):
        (root / d).mkdir(parents=True)
    zh = {
        "result.relations.status.nonePointHere": "未查询到关联数据",
        "result.relations.note": "关系为观测到的关联线索，不构成恶意结论；对方性质以自身证据为准。",
        "ops.pending.digestEmptyHint": "没有待处理条目；可用「一键关已恢复项」清理",
        "ops.pending.closeRecovered.button": "一键关已恢复项",
        "ops.pending.closeRecovered.consequence": "只关单——不停用源 does NOT disable sources；仅处理两族 tickets",
        # #1487 卡片标题中性化(ops-card-ask-title)的规范键
        "ops.pending.ask": "源 {source} 等你裁决",
        "result.relations.status.off": "解析器未配置",
        "csvExport.truncatedLines": "已截断 {n} 行",
        "sources.keyType.banner": "{type}查询已关闭：整站不查{type}，源和证据索引照常刷新；打开开关即恢复。",
        "sources.picker.accessNote": "按源授权：勾中一个源，这把 key 就能查它的所有类型。",
        "sources.sub.url": "URL",
        # #1458 BY-NC 许可组(attribution-license-by-nc)的规范键
        "sources.detail.attributionLicenseByNc":
            "许可：CC BY-NC 4.0（要求署名；非商用，用于保护自家系统不算商用）",
        # #1447 属性通道两组(attr-domain-reg-date-chip / attr-domain-reg-note)的规范键
        "asset.domain_reg_date": "域名注册日",
        "result.observable.domainAttrsTitle": "域名属性",
        "result.observable.domainAttrsTitle": "域名属性",
        "result.observable.domainAttrsNote": "注册日来自每日新注册的域名清单，只说明这个域名有多新，不是指控。",
        # P1-1(review-1473):定稿句不含退役词子串「注册域」(「每日新注册的域名」跨词避让),keyphrase 恢复全文核
        # #1457 ONYPHE 署名许可组(attribution-license-onyphe)的规范键
        "sources.detail.attributionLicenseOnyphe": "许可：未明示；转载须署名 ONYPHE（书面确认中）",
        # #1511 T4 热门域两组(popular-host-notice / popular-host-chip)的规范键
        "popularHost.notice":
            "公共服务主机：它出现在情报里，说明有样本联系过它、或清单把它列了，不等于主机本身恶意。",
        "asset.popular_host": "公共服务主机",
        # #1586 运营 tab 名组(admin-tab-ops-label)的规范键
        "admin.tab.ops": "运营",
        # #1667 哈希结论 suspicious 档(hash-conclusion-suspicious)的规范键
        "hashConclusion.suspicious": "可疑",
        # #1677 详情层内容未变行(sources-detail-content-unchanged)的规范键
        "sources.detail.contentUnchanged": "内容未变",
        # #1740 上传体帽(file-upload-too-large / -hint)的 zh 规范键
        "fileUpload.tooLarge": "文件超过 16MB 限制",
        "fileUpload.tooLargeHint": "换一个 16MB 以内的文件再试",
        # #1459:threatcluster 详情层署名许可串(专用键)
        "sources.detail.attributionLicenseThreatcluster": "许可：自用与非商业社区防御免费，须署名 ThreatCluster；作为商业产品或服务的一部分转发需授权",
        # #1747 停用原因行两组(sources-disabled-reason-label / -license)的规范键
        "sources.detail.disabledReason": "停用原因",
        "sources.detail.disabledReason.license": "许可冲突停用（代码钉死，2026-12-21 所有者裁）",
    }
    (root / "frontend/src/components/__tests__" / "FileUpload.test.tsx").write_text(
        "// fixture\n"
        "expect(translate(\"zh-CN\", \"fileUpload.tooLarge\")).toBe(\"文件超过 16MB 限制\");\n"
        "expect(translate(\"zh-CN\", \"fileUpload.tooLargeHint\")).toBe(\"换一个 16MB 以内的文件再试\");\n",
        encoding="utf-8")
    (root / "frontend/src/pages/__tests__" / "SourcesPage.test.tsx").write_text(
        "// fixture\n"
        "expect(translate(\"zh-CN\", \"sources.detail.attributionLicenseByNc\"))"
        ".toBe(\"许可：CC BY-NC 4.0（要求署名；非商用，用于保护自家系统不算商用）\");\n"
        "expect(translate(\"en\", \"sources.detail.attributionLicenseByNc\"))"
        ".toBe(\"License: CC BY-NC 4.0 (attribution required; non-commercial — defending your own systems is not commercial use)\");\n",
        encoding="utf-8")
    en = {k: v for k, v in zh.items()}
    en.update({
        "result.relations.status.nonePointHere": "No related data found",
        "result.relations.note": "Relations are observed association clues, not a conclusion of maliciousness",
        "ops.pending.digestEmptyHint": "These items do not participate in \"Close recovered\"",
        "ops.pending.closeRecovered.button": "Close recovered items",
        "ops.pending.closeRecovered.consequence": "It only closes the tickets — it does NOT disable sources",
        # #1487 卡片标题中性化(ops-card-ask-title)的 en 规范键
        "ops.pending.ask": "Source {source} needs your ruling",
        "result.relations.status.off": "Resolver not configured",
        "csvExport.truncatedLines": "{n} lines truncated",
        "sources.keyType.banner": "{Type} lookups are off: the whole site skips {type} queries; sources and evidence indexes keep refreshing. Turn the switch back on to restore them.",
        "sources.picker.accessNote": "Access is per source: picking a source lets this key query every type it provides.",
        "sources.sub.url": "URL",
        "sources.detail.attributionLicenseByNc":
            "License: CC BY-NC 4.0 (attribution required; non-commercial — defending your own systems is not commercial use)",
        "asset.domain_reg_date": "Registered",
        "result.observable.domainAttrsTitle": "Domain attributes",
        "result.observable.domainAttrsNote": "The registration date comes from a newly registered domain list. It says how new the domain is; it is not an accusation.",
        "sources.detail.attributionLicenseOnyphe": "License: not stated; credit ONYPHE when redistributing (written confirmation pending)",
        "sources.detail.attributionLicenseThreatcluster": "License: free for your own environment and non-commercial community defense work with attribution to ThreatCluster; redistribution as part of a commercial product or service requires a license",
        "popularHost.notice":
            "Popular service host: it appears in intel because samples contacted it or a feed listed it — that does not mean the host itself is malicious.",
        "asset.popular_host": "Popular service host",
        # #1586 运营 tab 名组(admin-tab-ops-label)的 en 规范键
        "admin.tab.ops": "Operations",
        # #1667 哈希结论 suspicious 档(hash-conclusion-suspicious)的 en 同名键
        "hashConclusion.suspicious": "Suspicious",
        # #1677 详情层内容未变行(sources-detail-content-unchanged)的 en 同名键
        "sources.detail.contentUnchanged": "Unchanged",
        # #1740 上传体帽(file-upload-too-large / -hint)的 en 同名键
        "fileUpload.tooLarge": "File exceeds 16MB limit",
        "fileUpload.tooLargeHint": "Try a file under 16MB",
        # #1747 停用原因行两组(sources-disabled-reason-label / -license)的 en 同名键
        "sources.detail.disabledReason": "Disabled reason",
        "sources.detail.disabledReason.license": "Disabled for a license conflict (code-pinned, ruled by owner 2026-12-21)",
    })
    (root / ccs.ZH_LOCALE).write_text(json.dumps(zh, ensure_ascii=False), encoding="utf-8")
    (root / ccs.EN_LOCALE).write_text(json.dumps(en, ensure_ascii=False), encoding="utf-8")
    (root / "scripts/contrast_scan.py").write_text(
        'page.wait_for_text(TEXT["result.relations.status.nonePointHere"], timeout=5000)\n'
        'page.wait_for_text(TEXT["result.relations.status.nonePointHere"], timeout=5000)\n'
        'page.wait_for_text(TEXT["result.relations.status.off"], timeout=5000)\n'
        'page.wait_for_text(TEXT["result.relations.status.off"], timeout=5000)\n'
        'KEYTYPE_BANNER_URL = _text_raw["sources.keyType.banner"].replace("{type}", "URL")\n', encoding="utf-8"
    )
    (root / "frontend/src/components/__tests__/RelationsSection.test.tsx").write_text(
        '// 注:关系为推断结果，不构成恶意结论\n'
        'expect(await screen.findByText(/No related data found|未查询到关联数据/))\n'
        'expect(await screen.findByText("Resolver not configured"))\n', encoding="utf-8"
    )
    (root / "frontend/src/components/RelationsSection.tsx").write_text(
        '// 段底声明:关系为推断结果，不构成恶意结论\n', encoding="utf-8"
    )
    # #1457 ONYPHE 署名许可组:SourcesPage 测试断言镜像(zh/en 现文案都要出现)
    (root / "frontend/src/pages/__tests__/SourcesPage.test.tsx").write_text(
        '// #1458 BY-NC 与 #1457 ONYPHE 两组许可断言镜像(后写覆盖先写,两组并进这一次 write)\n'
        'expect(translate("zh-CN", "sources.detail.attributionLicenseByNc"))\n'
        '  .toBe("许可：CC BY-NC 4.0（要求署名；非商用，用于保护自家系统不算商用）");\n'
        'expect(translate("en", "sources.detail.attributionLicenseByNc"))\n'
        '  .toBe("License: CC BY-NC 4.0 (attribution required; non-commercial — defending your own systems is not commercial use)");\n'
        'expect(translate("zh-CN", "sources.detail.attributionLicenseOnyphe"))\n'
        '  .toBe("许可：未明示；转载须署名 ONYPHE（书面确认中）");\n'
        'expect(translate("en", "sources.detail.attributionLicenseOnyphe"))\n'
        '  .toBe("License: not stated; credit ONYPHE when redistributing (written confirmation pending)");\n'
        '// #1747 停用原因行两组断言镜像(zh/en 现文案都要出现)\n'
        'expect(translate("zh-CN", "sources.detail.disabledReason")).toBe("停用原因");\n'
        'expect(translate("zh-CN", "sources.detail.disabledReason.license")).toBe("许可冲突停用（代码钉死，2026-12-21 所有者裁）");\n'
        'expect(translate("en", "sources.detail.disabledReason")).toBe("Disabled reason");\n'
        'expect(translate("en", "sources.detail.disabledReason.license")).toBe("Disabled for a license conflict (code-pinned, ruled by owner 2026-12-21)");\n',
        encoding="utf-8")
    # #1458 评审 P2-4:csv-attribution-by-nc-notice 组(literal 规范 + 测试镜像)
    (root / "frontend/src/components/csvExport.ts").write_text(
        'if (entry.license === "by-nc") cells.push("CC BY-NC 4.0 (non-commercial)");\n',
        encoding="utf-8")
    (root / "frontend/src/components/ExportCsv.test.ts").write_text(
        'expect(line).toBe("...CC BY-NC 4.0 (non-commercial)...");\n',
        encoding="utf-8")
    # #1459:threatcluster 署名条目的两个 usage-shape 镜像面(csvExport.ts
    # 的 threatcluster 条目并进下方 smet 那次 write——后写覆盖先写,#1480 并入后)
    (root / "frontend/src/pages/SourcesPage.tsx").write_text(
        '{t(CSV_ATTRIBUTION[s.name].licenseKey ?? "sources.detail.attributionLicense")}\n'
        '#1677: 内容未变行 const c = t("sources.detail.contentUnchanged");\n',
        encoding="utf-8"
    )
    (root / "frontend/src/components/__tests__/assetChips.test.ts").write_text(
        '// #1447 zh 词表值「域名注册日」由 canonical-each 镜像钉在本文件\n'
        '"asset.domain_reg_date": "Registered",\n'
        '// #1511 zh 词表值「公共服务主机」在本注释(canonical-each 镜像面)\n'
        '"asset.popular_host": "Popular service host",\n', encoding="utf-8"
    )
    # #1511 T4 热门域说明组的镜像:面板测试双语断言(与真仓同字面;
    # #1667 suspicious 断言镜像并进同一次 write,见下方 hash-conclusion 组)
    (root / "frontend/src/pages/__tests__/OpsPendingSection.test.tsx").write_text(
        'describe("一键关已恢复项 / Close recovered items")\n'
        'await user.click(await screen.findByText("Close recovered items"))\n'
        'expect(await screen.findByText(/only closes the tickets/))\n'
        'expect(await screen.findByText(/does NOT disable sources/))\n'
        '# #1487 标题断言镜像(ops-card-ask-title literal 落点,与真仓同字面)\n'
        'expect(await screen.findByText("Source spamhaus_drop needs your ruling"))\n', encoding="utf-8"
    )
    # #1667 哈希结论 suspicious 档(hash-conclusion-suspicious)的两个 literal 镜像面
    (root / "frontend/src/components/__tests__/ResultTableHash.test.tsx").write_text(
        '// #1667 可疑哈希顶层结论断言镜像(literal 落点,与真仓同字面)\n'
        'expect(screen.getByText("Suspicious"))\n', encoding="utf-8")
    (root / "frontend/src/components/__tests__/ObservableDetailPanel.test.tsx").write_text(
        'expect(screen.getByText("Popular service host: it appears in intel because samples '
        'contacted it or a feed listed it — that does not mean the host itself is malicious."))\n'
        'expect(screen.getByText("公共服务主机：它出现在情报里，说明有样本联系过它、或清单把它列了，不等于主机本身恶意。"))\n'
        '// #1667 可疑哈希详情牌断言镜像(literal 落点,与真仓同字面)\n'
        'expect(screen.getByText("Suspicious"))\n', encoding="utf-8")
    (root / "frontend/src/pages/__tests__/OpsPage.test.tsx").write_text(
        '# #1487 标题断言镜像(ops-card-ask-title literal 落点,与真仓同字面)\n'
        'expect(screen.getByText("Source spamhaus_drop needs your ruling"));\n', encoding="utf-8"
    )
    (root / "frontend/src/LookupView.tsx").write_text(
        'const label = t("csvExport.truncatedLines", {n: truncated ?? 0});\n', encoding="utf-8"
    )
    (root / "backend/main.py").write_text(
        'raise HTTPException(400, "CSV could not be parsed")\n', encoding="utf-8"
    )
    (root / "backend/tests/core/test_main_routes.py").write_text(
        'assert resp.json()["detail"] == "CSV could not be parsed"\n', encoding="utf-8"
    )
    # smet-nrd-attribution-url 组(#1460 评审 P2-4)的夹具:规范侧
    # 源头注 + 前端详情层,现措辞与真仓一致。
    (root / "backend/ipdb/_sources").mkdir(parents=True, exist_ok=True)
    (root / "backend/ipdb/_sources/smet_nrd.py").write_text(
        'attribution required: "smet.cz (https://smet.cz/nrd/)"\n',
        encoding="utf-8")
    (root / "frontend/src/components/csvExport.ts").write_text(
        'if (entry.licenseKey === "sources.detail.attributionLicenseByNc") '
        'cells.push("CC BY-NC 4.0 (non-commercial)");\n'
        'threatcluster: {\n'
        '    licenseKey: "sources.detail.attributionLicenseThreatcluster",\n'
        '  },\n'
        'smet_nrd: { name: "smet.cz", url: "https://smet.cz/nrd/" },\n',
        encoding="utf-8")
    # e4b-worklist-basis-notice 组(#1412 评审 P2-7)的夹具:规范侧
    # key_verdict_worklist.py + 测试断言镜像,现措辞与真仓一致。
    (root / "backend/ipdb/_eval").mkdir(parents=True, exist_ok=True)
    (root / "backend/ipdb/_eval/key_verdict_worklist.py").write_text(
        "逐条记 basis", encoding="utf-8")
    (root / "backend/tests/eval").mkdir(parents=True, exist_ok=True)
    (root / "backend/tests/eval/test_key_verdict_worklist.py").write_text(
        "逐条记 basis", encoding="utf-8")
    # monthly-keyed-evidence-heading 组(#1475)的夹具:规范侧 monthly.py
    # 节标题 + 两个镜像(测试落位断言、月轮壳注释),现措辞与真仓一致。
    (root / "backend/ipdb/_eval/monthly.py").write_text(
        'lines += ["", "## 域名 / 网址 / 文件哈希的证据", "", *keyed_lines]\n',
        encoding="utf-8")
    (root / "backend/tests/eval/test_eval_keyed_monthly.py").write_text(
        'assert "## 域名 / 网址 / 文件哈希的证据" in md\n', encoding="utf-8")
    (root / "scripts/monthly_eval.sh").write_text(
        '# 产物进月报「域名 / 网址 / 文件哈希的证据」节\n', encoding="utf-8")
    (root / "doc/MANUAL.zh-CN.md").write_text(
        '空态写「未查询到关联数据」;解析器未配置时明说。\n'
        '选择器:勾中一个源,这把 key 就能查它的所有类型;多组勾一次即可。\n'
        '证据只来自带域名 / URL / 哈希行的源(现在 ThreatFox、tweetfeed、URLhaus、'
        'ransomware_live、netapi_domains、spamdomains、loldrivers、phishunt、aprensec_malware、phishing_database、smet_nrd、threatdefence、threatcluster 十三个；'
        'threatdefence、threatcluster 与 artex_ioc_feed 自己也有 IP 行,其余十六家都没有：netapi_domains、spamdomains 与 sgitf_ai_agents 只有域名行),各自的 IP 证据一点没变。\n'
        '#1447 属性通道:芯片显示「域名注册日」;注册日来自每日新注册的域名清单;详情面板在「域名属性」区块显示。\n'
        '#1511 热门域:查询域名/网址命中热门主域名或其厂商子域时,结果带「公共服务主机」标签——公共服务主机：它出现在情报里，说明有样本联系过它、或清单把它列了，不等于主机本身恶意。\n'
        '#1586 管理台:登录后是五个 tab——Sources、API 密钥、Tasks、运营、设置。\n'
        '#1456 评审 P2-5:URL 证据的记法各源不同:URLhaus、phishunt 和 threatdefence 同时记到 URL 和主机域名上。\n'
        '#1576 评审 P2-1:十九个带证据索引的源一起建键库。\n'
        '#1578 cron 轮失败告警:轮包装层 ' + ccs.ZH_CRON_FAIL_ALERT + '(正文带退出码与日志尾行)。\n'
        '#1651 加源流程: ' + ccs.ZH_LICENSE_GATE + '(同 en 条一起改)。\n'
        '#1651 r2 sgitf 口径: ' + ccs.ZH_SGITF_ATTR + '\n'
        '| sgitf_ai_agents | SGITF | …' + ccs.ZH_SGITF_ROW + '；只有域名行） |\n'        '#1626 容器日志:每行日志带应用级 UTC 时间戳（行内 asctime，对时以它为准）;compose 健康轮每 30 秒从容器内 127.0.0.1 打的 `GET /api/db-status` 不产生 access log 行（4xx/5xx 仍保留）。\n'
        + ccs.ZH_REDLINE + '\n'
        + ccs.SECOND_EDGE_ATTRIBUTION + '\n', encoding="utf-8")
    (root / "doc/MANUAL.md").write_text(
        'empty state says "No related data found"; "Resolver not configured" is stated.\n'
        'picker: picking a source lets this key query every type it provides; one check covers them all.\n'
        'Evidence comes only from sources that carry domain / URL / hash rows (today ThreatFox, '
        'tweetfeed, URLhaus, ransomware_live, netapi_domains, spamdomains, loldrivers, phishunt, aprensec_malware, phishing_database, smet_nrd, threatdefence and threatcluster — '
        'threatdefence, threatcluster and artex_ioc_feed also carry IP rows, the other sixteen carry none: netapi_domains, spamdomains and sgitf_ai_agents only domain rows); their IP evidence is unchanged.\n'
        '#1447 attribute channel: domain_reg_date (Registered). The registration date comes from a newly '
        'registered domain list. It says how new the domain is; it is not an accusation. The expanded detail panel '
        'shows it in a dedicated "Domain attributes" block, with the source on hover.\n'
        '#1511 popular host: Popular service host: it appears in intel because samples '
        'contacted it or a feed listed it — that does not mean the host itself is malicious.\n'
        '#1586 admin console: After sign-in you get five tabs — Sources, API Keys, Tasks, Operations and Settings.\n'
        '#1456 review P2-5: Sources differ in how URL evidence is filed: URLhaus, phishunt and threatdefence file it under both the URL key and the host\'s domain.\n'
        '#1576 review P2-1: The nineteen sources with an evidence index also build key stores.\n'
        '#1578 cron-lane failure alert: the round wrapper ' + ccs.EN_CRON_FAIL_ALERT + ' (body carries the exit code and the log tail).\n'
        '#1651 add-source flow: ' + ccs.EN_LICENSE_GATE + ' (#1651; change together with the zh entry).\n'
        '#1651 r2 sgitf ruling: ' + ccs.EN_SGITF_ATTR + '\n'
        '| sgitf_ai_agents | SGITF | …' + ccs.EN_SGITF_ROW + '\n'        '#1626 container logs: every log line carries an application-level UTC timestamp (in-line asctime; trust it for clock correlation); the compose healthcheck hits GET /api/db-status from inside the container every 30 seconds — those hits do not produce access-log lines (4xx/5xx are still kept).\n'
        + ccs.EN_REDLINE + '\n'
        + ccs.SECOND_EDGE_ATTRIBUTION + '\n', encoding="utf-8")
    # #1007 红线组的夹具(规范侧 doc/CONTEXT.md / README.md + zh 镜像
    # README.zh-CN.md;句原文与真仓一字不改)。
    (root / "doc/CONTEXT.md").write_text(ccs.ZH_REDLINE + '\n', encoding="utf-8")
    # #1433 署名串组的夹具(镜像源模块常量,单行逐字)
    (root / "backend/ipdb/_sources").mkdir(parents=True, exist_ok=True)
    (root / "backend/ipdb/_sources/second_edge_intel.py").write_text(
        'ATTRIBUTION = "' + ccs.SECOND_EDGE_ATTRIBUTION + '"\n',
        encoding="utf-8")
    (root / "README.zh-CN.md").write_text(
        '**隐私与出网**:' + ccs.ZH_REDLINE + '\n'
        # #1487 健康轮分句(zh 落点,现措辞与真仓一致)
        '体检发现问题的源会进管理台「待处理」\n', encoding="utf-8")
    (root / "README.md").write_text(
        '**Privacy and outbound traffic**: ' + ccs.EN_REDLINE + '\n'
        # #1487 health-round clause (en landing, verbatim as in the real repo)
        'sources with a problem found by the check land in\n', encoding="utf-8")
    # #1333 同起点审计话术组的夹具(规范侧 round-report.mjs NOT_DONE_HUMAN 人话
    # 句含盘点去向短语;8 个镜像各含同一短语,与真仓同字面)。
    phrase = "同起点盘点在开发机月轮腿按月跑"
    (root / "ops/pipeline-core/pipeline").mkdir(parents=True, exist_ok=True)
    (root / "ops/pipeline-core/pipeline/round-report.mjs").write_text(
        'SAME_START_AUDIT: (reason) => (reason != null\n'
        '    ? "同起点审计未开:IP_RADAR_SAME_START_AUDIT 未设;' + phrase + ',#1333"\n'
        '    : null),\n', encoding="utf-8")
    (root / "ops/pipeline-core/pipeline/steps.mjs").write_text(
        'reason: "IP_RADAR_SAME_START_AUDIT 未设(缺省关;' + phrase + ',#1333)",\n', encoding="utf-8")
    (root / "ops/pipeline-core").mkdir(exist_ok=True)
    (root / "ops/pipeline-core/spawn-contract.mjs").write_text(
        '{ name: "IP_RADAR_SAME_START_AUDIT", default: "0(缺省关;' + phrase + ',#1333)" },\n', encoding="utf-8")
    (root / "deploy").mkdir(exist_ok=True)
    (root / "deploy/ops-cron-v2.sh").write_text(
        '#   不设不摘:同起点盘点在开发机月轮腿按月跑(#755/#1333)。\n', encoding="utf-8")
    (root / "ops/agent-v2/tests/fixtures/round-report/2026-12-05-1900-health").mkdir(
        parents=True, exist_ok=True)
    (root / "ops/agent-v2/tests/fixtures/round-report/2026-12-05-1900-health/08b-same-start-audit.json").write_text(
        '{"reason": "IP_RADAR_SAME_START_AUDIT 未设(缺省关;' + phrase + ',#1333)"}\n', encoding="utf-8")
    (root / "ops/agent-v2/tests").mkdir(parents=True, exist_ok=True)
    (root / "ops/agent-v2/tests/round-report.test.mjs").write_text(
        'assert.match(rep, /同起点盘点在开发机月轮腿按月跑/);\n', encoding="utf-8")
    (root / "scripts/contrast_scan.py").write_text(
        (root / "scripts/contrast_scan.py").read_text(encoding="utf-8")
        + 'OPS_REPORT_MD = """\n- SAME_START_AUDIT:同起点盘点在开发机月轮腿按月跑,#1333\n"""\n',
        encoding="utf-8")
    (root / "frontend/src/__fixtures__/ops-reports").mkdir(parents=True, exist_ok=True)
    (root / "frontend/src/__fixtures__/ops-reports/2026-12-05-1900-health.md").write_text(
        '- SAME_START_AUDIT:同起点盘点在开发机月轮腿按月跑,#1333。 — 08b-same-start-audit.json\n',
        encoding="utf-8")
    (root / "frontend/src/pages/__tests__/OpsPackagesSection.test.tsx").write_text(
        'expect(audit?.textContent).toContain("同起点盘点在开发机月轮腿按月跑,#1333。");\n',
        encoding="utf-8")
    # #1445 评审 P2-3 发现轮门文案两组的夹具:规范侧 gates.mjs 门字面量 +
    # ops 轮报 gates.json 夹具、前端报告夹具、前端页面测试三处镜像。
    (root / "ops/pipeline-core/pipeline/gates.mjs").write_text(
        'return pass(`测量 5 行;存在性+独占率宿主复算全符(#208 T2)`, inputs);\n'
        'return pass(`入队 3;门槛=独占率≥0.25(常量);穷尽哨过`, inputs);\n', encoding="utf-8")
    gate_fixture_dir = (root / "ops/agent-v2/tests/fixtures/round-report"
                        "/2026-12-05-0500-discover")
    gate_fixture_dir.mkdir(parents=True, exist_ok=True)
    (gate_fixture_dir / "gates.json").write_text(
        '{"gates": [{"gate": "G_MEASURE", "reason": "存在性+独占率宿主复算全符(#208 T2)"},\n'
        '          {"gate": "G_ENQUEUE", "reason": "门槛=独占率≥0.25(常量)"}]}\n', encoding="utf-8")
    (root / "frontend/src/__fixtures__/ops-reports/2026-12-05-0500-discover.md").write_text(
        '| G_MEASURE | MEASURE | PASS | 测量 5 行;存在性+独占率宿主复算全符(#208 T2) |\n'
        '| G_ENQUEUE | ENQUEUE | PASS | 入队 3;门槛=独占率≥0.25(常量) |\n', encoding="utf-8")
    (root / "frontend/src/pages/__tests__/opsReport.test.ts").write_text(
        'expect(DISCOVER_GATE_HUMAN.G_MEASURE!("测量 5 行;存在性+独占率宿主复算全符", zh))\n'
        'expect(DISCOVER_GATE_HUMAN.G_ENQUEUE!("入队 3;门槛=独占率≥0.25(常量)", zh))\n', encoding="utf-8")
    return root


def entry(eid: str) -> list[dict]:
    return [e for e in ccs.ROSTER if e["id"] == eid]


def test_stale_zh_copy_reds_other_mirrors(tmp_path):
    """zh 文案改了:其余镜像(测试断言、双语手册)各自要红。T3 起 contrast
    等待串读键(#1254-2),不再靠「文案在文件里出现过」核——写死句子的旧形状
    由 test_stale_hardcoded_wait_string_goes_red 单独钉。"""
    root = _minimal_repo(tmp_path)
    zh = json.loads((root / ccs.ZH_LOCALE).read_text(encoding="utf-8"))
    zh["result.relations.status.nonePointHere"] = "有这类数据，但没有一条指向它；这不等于它没有"
    (root / ccs.ZH_LOCALE).write_text(json.dumps(zh, ensure_ascii=False), encoding="utf-8")
    failures = ccs.check(root, roster=entry("relations-none-point-here"))
    joined = "\n".join(failures)
    assert "RelationsSection.test.tsx" in joined, joined
    assert "doc/MANUAL" in joined, joined
    assert "修法" in joined


def test_digest_empty_hint_drop_names_canonical_file_goes_red(tmp_path):
    """review-1254 P1 空 check ① + T3 #1254-fix P2-C 合一(#1274 P2-3,原两条
    单测对同一夹具做同一改动):digestEmptyHint 删掉按钮点名必须红——canon_requires
    承担「规范文案必须点名『一键关已恢复项』」,红消息点名规范文件(zh-CN.json)。
    原实现只查 zh-CN.json 里那七个字在不在,按钮键本身就含这七个字,照绿。"""
    root = _minimal_repo(tmp_path)
    zh = json.loads((root / ccs.ZH_LOCALE).read_text(encoding="utf-8"))
    zh["ops.pending.digestEmptyHint"] = "没有待处理条目。"  # 按钮点名删掉了
    (root / ccs.ZH_LOCALE).write_text(json.dumps(zh, ensure_ascii=False), encoding="utf-8")
    failures = ccs.check(root, roster=entry("ops-digest-close-recovered"))
    joined = "\n".join(failures)
    assert failures, "digestEmptyHint 删掉按钮点名应红(canon_requires)"
    assert "空 check" in joined, joined
    assert "digestEmptyHint" in joined or "一键关已恢复项" in joined, joined
    assert "frontend/src/i18n/locales/zh-CN.json" in joined, joined


def test_p1_note_changed_without_comment_goes_red(tmp_path):
    """review-1254 P1 空 check ②:声明改写(不再含「不构成恶意结论」),
    RelationsSection.tsx 注释没跟,literal 镜像必须红。"""
    root = _minimal_repo(tmp_path)
    zh = json.loads((root / ccs.ZH_LOCALE).read_text(encoding="utf-8"))
    zh["result.relations.note"] = "关系为推断结果,供参考"  # 定稿句换掉了
    (root / ccs.ZH_LOCALE).write_text(json.dumps(zh, ensure_ascii=False), encoding="utf-8")
    failures = ccs.check(root, roster=entry("relations-note"))
    joined = "\n".join(failures)
    assert joined, "声明改写、注释没跟应红"
    assert "空 check" in joined, joined


def test_p2_1_missing_en_key_is_red_not_silent(tmp_path):
    """review-1254 P2-1:canonical-each 的 en 键缺失必须红,原实现取空串恒真。"""
    root = _minimal_repo(tmp_path)
    en = json.loads((root / ccs.EN_LOCALE).read_text(encoding="utf-8"))
    del en["ops.pending.closeRecovered.button"]
    (root / ccs.EN_LOCALE).write_text(json.dumps(en, ensure_ascii=False), encoding="utf-8")
    failures = ccs.check(root, roster=entry("ops-digest-close-recovered"))
    joined = "\n".join(failures)
    assert joined, "en 键缺失应红"
    assert "en 键" in joined, joined


def test_stale_hardcoded_wait_string_goes_red(tmp_path):
    """T3(#1249 原样,直接回放):contrast 等待串写死句子(不走 TEXT 键)必须
    红——usage-shape 的 anchor 零命中,红消息点名 scripts/contrast_scan.py。"""
    root = _minimal_repo(tmp_path)
    (root / "scripts/contrast_scan.py").write_text(
        'page.wait_for_text("未查询到关联数据", timeout=5000)\n', encoding="utf-8")
    failures = ccs.check(root, roster=entry("relations-none-point-here"))
    joined = "\n".join(failures)
    assert failures, "写死句子的等待串应红(anchor 零命中)"
    assert "scripts/contrast_scan.py" in joined, joined


def test_wait_string_fixed_in_only_one_of_two_places_goes_red(tmp_path):
    """T3(#1249 同型):同一句两处等待串只改一处——anchor 仍命中、形状也合,
    只有命中数少于 min_hits,必须红。"""
    root = _minimal_repo(tmp_path)
    (root / "scripts/contrast_scan.py").write_text(
        'page.wait_for_text(TEXT["result.relations.status.nonePointHere"], timeout=5000)\n'
        'page.wait_for_text("未查询到关联数据", timeout=5000)\n', encoding="utf-8")
    failures = ccs.check(root, roster=entry("relations-none-point-here"))
    joined = "\n".join(failures)
    assert failures, "两处只改一处应红(min_hits 不足)"
    assert "scripts/contrast_scan.py" in joined, joined
    assert "少于要求" in joined, joined


def test_en_drift_zh_intact_also_red(tmp_path):
    """en 改、zh/镜像没跟(same-key 键删除方向)也红。"""
    root = _minimal_repo(tmp_path)
    en = json.loads((root / ccs.EN_LOCALE).read_text(encoding="utf-8"))
    del en["result.relations.status.nonePointHere"]
    (root / ccs.EN_LOCALE).write_text(json.dumps(en, ensure_ascii=False), encoding="utf-8")
    failures = ccs.check(root, roster=entry("relations-none-point-here"))
    assert any("镜像键" in f for f in failures), failures


def test_no_op_when_everything_synced(tmp_path):
    root = _minimal_repo(tmp_path)
    assert ccs.check(root) == []


# ---------- ④ P2-3:名单 × 每条镜像的漂移矩阵 ----------

def _copy_files(root: Path, rels: set[str]) -> Path:
    """从真仓按相对路径拷文件到夹具根(locale 两份必拷)。"""
    for rel in {ccs.ZH_LOCALE, ccs.EN_LOCALE} | rels:
        src = REPO_ROOT / rel
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    return root


def _remove_evidence(root: Path, canon: dict, mirror: dict) -> None:
    """把「那条镜像」的证据从夹具里删掉(动的是镜像侧;canonical 动了会连环
    红,点名就分不清了)。"""
    path = root / mirror["path"]
    text = path.read_text(encoding="utf-8")
    policy = mirror["policy"]
    if policy == "same-key":
        data = json.loads(text)
        del data[mirror["key"]]
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return
    zh = json.loads((root / ccs.ZH_LOCALE).read_text(encoding="utf-8"))
    en = json.loads((root / ccs.EN_LOCALE).read_text(encoding="utf-8"))
    if policy == "canonical-text":
        key = canon["key"]
        target = zh[key] if mirror.get("from", "zh") == "zh" else en[key]
        text = text.replace(target, "[已漂移]")
    elif policy == "canonical-each":
        text = text.replace(zh[mirror.get("zh_key", canon["key"])], "[已漂移]")
        text = text.replace(en[mirror.get("en_key", canon["key"])], "[已漂移]")
    elif policy == "literal":
        text = text.replace(mirror["text"], "[已漂移]")
    elif policy == "keyphrase":
        limit = mirror.get("chars")
        if limit is None:
            limit = len(zh[canon["key"]]) if len(zh[canon["key"]]) <= 16 else 8
        text = text.replace(zh[canon["key"]][:limit], "[已漂移]")
    elif policy == "usage-shape":
        if "wait_for_text" in mirror.get("must_match", ""):
            # T3 等待串镜像的漂移形状 = #1249 原样:退回写死句子(anchor 零命中)。
            text = text.replace(f'wait_for_text({mirror["anchor"]}',
                                'wait_for_text("[已漂移]")')
        elif "?? 0" in mirror.get("must_match", ""):
            # 漂移形状 = 插值还在、`?? 0` 缺省没了(#991 原样)。
            text = "\n".join(
                ln.replace("?? 0", "undefined") if mirror["anchor"] in ln else ln
                for ln in text.splitlines()) + "\n"
        else:
            # 漂移形状(#1372 同型)= 退回手抄原文(anchor 零命中)。
            text = text.replace(mirror["anchor"], 'TEXT["[已漂移]"]')
    path.write_text(text, encoding="utf-8")


@pytest.mark.parametrize("eid,mi", [
    (e["id"], i) for e in ccs.ROSTER for i in range(len(e["mirrors"]))
], ids=lambda v: v if isinstance(v, str) else f"m{v}")
def test_every_mirror_detects_its_own_drift(tmp_path, eid, mi):
    """每条名单 × 每条镜像:删掉该镜像自己的证据,必须红且点名该镜像路径。"""
    e = next(x for x in ccs.ROSTER if x["id"] == eid)
    mirror = e["mirrors"][mi]
    root = _copy_files(Path(tmp_path) / "repo", {m["path"] for m in e["mirrors"]}
                       | {e["canonical"]["path"]})
    _remove_evidence(root, e["canonical"], mirror)
    failures = ccs.check(root, roster=[e])
    joined = "\n".join(failures)
    assert failures, f"{eid} 镜像 {mirror['path']} 证据删掉后应红"
    assert mirror["path"] in joined, (mirror["path"], joined)


def test_cron_fail_alert_manual_drift_red(tmp_path):
    """#1578:手册 cron 轮失败句改写而名单条没跟 → 两条各自红(变异证红钉)。"""
    root = _minimal_repo(tmp_path)
    for fname, const, entry in (("doc/MANUAL.zh-CN.md", ccs.ZH_CRON_FAIL_ALERT, "cron-fail-alert-runbook-zh"),
                                ("doc/MANUAL.md", ccs.EN_CRON_FAIL_ALERT, "cron-fail-alert-runbook-en")):
        t = (root / fname).read_text(encoding="utf-8").replace(const, "drifted copy")
        (root / fname).write_text(t, encoding="utf-8")
    failures = ccs.check(root)
    joined = "\n".join(failures)
    assert "cron-fail-alert-runbook-zh" in joined, joined
    assert "cron-fail-alert-runbook-en" in joined, joined


def test_license_gate_manual_drift_red(tmp_path):
    """#1651:加源流程 data_license 核对步手册句改写而名单条没跟 → 两条各自红(变异证红钉,#1578 同型)。"""
    root = _minimal_repo(tmp_path)
    for fname, const, entry in (("doc/MANUAL.zh-CN.md", ccs.ZH_LICENSE_GATE, "license-gate-manual-zh"),
                                ("doc/MANUAL.md", ccs.EN_LICENSE_GATE, "license-gate-manual-en")):
        t = (root / fname).read_text(encoding="utf-8").replace(const, "drifted copy")
        (root / fname).write_text(t, encoding="utf-8")
    failures = ccs.check(root)
    joined = "\n".join(failures)
    assert "license-gate-manual-zh" in joined, joined
    assert "license-gate-manual-en" in joined, joined


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))


