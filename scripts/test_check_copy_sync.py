#!/usr/bin/env python3
"""test_check_copy_sync.py — 文案多落点同步门自身的单测。

① 名单 schema 校验(全绿仓上 validate_schema 应零问题;坏名单应逐条点名);
② 对真仓跑一遍 check 应绿(红即真仓已漂,不许静默);
③ fixture 红(夹具由 _minimal_repo 生成器按名单从真仓现值拼出,
   新登记名单条自动带上自己的键/镜像):PR #1249 首轮形状(zh 改、contrast 等待串没跟)+ review-1254
   P1 的两个空 check 形状(digestEmptyHint 删掉按钮点名;声明改写注释没跟);
④ review-1254 P2-3:名单 × 每条镜像的参数化漂移矩阵——从真仓拷夹具,删掉
   那条镜像的证据,断言红且点名那个镜像(每个策略至少被自己的红测试钉住)。

跑法: /home/huxiao/dev/pi-ip-lookup-tool/backend/.venv/bin/python -m pytest scripts/test_check_copy_sync.py -q
"""
from __future__ import annotations

import importlib.util
import json
import re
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
    """最小夹具(生成器):按名单从真仓抽取每条需要的 locale 键与文案片段,
    自动拼出最小仓——新登记名单条不再需要手改夹具(test_no_op 全名单绿)。

    生成规则与 check() 的核法一一对应:
    - locale 键:canon.key / same-key / canonical-each 的 zh_key+en_key,
      值取真仓 locale 现值(漂移测试在此基础上改);
    - canonical / literal / canonical-text / canonical-each / keyphrase:
      把对应文案各写一行进目标路径;
    - usage-shape:从真仓镜像文件抄「anchor 命中且 must_match 相符」的行,
      取 min_hits 条(真仓 check 绿 ⇒ 这些行一定够数)。"""
    root = tmp_path / "repo"
    real_zh = json.loads(ZH.read_text(encoding="utf-8"))
    real_en = json.loads(EN.read_text(encoding="utf-8"))

    # 1) locale:名单里出现过的每个键,zh/en 各写真仓现值
    keys: set[str] = set()
    for e in ccs.ROSTER:
        if e["canonical"].get("key"):
            keys.add(e["canonical"]["key"])
        for m in e["mirrors"]:
            if m["policy"] == "same-key":
                keys.add(m["key"])
            elif m["policy"] == "canonical-each":
                keys.add(m.get("zh_key", e["canonical"]["key"]))
                keys.add(m.get("en_key", e["canonical"]["key"]))
    zh = {k: real_zh[k] for k in sorted(keys)}
    en = {k: real_en[k] for k in sorted(keys)}
    for rel, data in ((ccs.ZH_LOCALE, zh), (ccs.EN_LOCALE, en)):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")

    def canon_text(e: dict, lang: str) -> str | None:
        c = e["canonical"]
        if c.get("key"):
            return (zh if lang == "zh" else en).get(c["key"])
        return c.get("text") if lang == "zh" else None

    # 2) 规范侧 / 镜像文件:按路径累积所需片段(每片段一行)
    frags: dict[str, list[str]] = {}

    def need(rel: str, line: str | None) -> None:
        if line is not None:
            frags.setdefault(rel, []).append(line)

    for e in ccs.ROSTER:
        c = e["canonical"]
        need(c["path"], c.get("literal"))
        for m in e["mirrors"]:
            rel, pol = m["path"], m["policy"]
            if pol == "same-key":
                continue  # locale 键已由第 1 步覆盖
            if pol == "canonical-text":
                need(rel, canon_text(e, m.get("from", "zh")))
            elif pol == "canonical-each":
                need(rel, zh[m.get("zh_key", c["key"])])
                need(rel, en[m.get("en_key", c["key"])])
            elif pol == "literal":
                need(rel, m["text"])
            elif pol == "keyphrase":
                t = canon_text(e, "zh")
                limit = m.get("chars")
                if limit is None and t is not None:
                    limit = len(t) if len(t) <= 16 else 8
                need(rel, t[:limit] if t is not None else None)
            elif pol == "usage-shape":
                lines = (REPO_ROOT / rel).read_text(
                    encoding="utf-8", errors="replace").splitlines()
                hits = [ln for ln in lines
                        if m["anchor"] in ln and re.search(m["must_match"], ln)]
                floor = m.get("min_hits", 1)
                assert len(hits) >= floor, (e["id"], rel, len(hits), floor)
                for ln in hits[:floor]:
                    need(rel, ln)
    for rel, lines in frags.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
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
        # 规范条可为 locale 键(key)或 literal 双人组(text);literal 的关键短语
        # 同样落在镜像文件里,注入即红(#1864 mem-budget 句同型)。
        base = zh[canon["key"]] if "key" in canon else canon.get("text", "")
        limit = mirror.get("chars")
        if limit is None:
            limit = len(base) if len(base) <= 16 else 8
        text = text.replace(base[:limit], "[已漂移]")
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




# ── #2013:literal_re 数字槽骨架 + number_same_as zh/en 数字对账 ──

def test_doc_number_parser():
    assert ccs._doc_number("22") == 22
    assert ccs._doc_number("二十二") == 22
    assert ccs._doc_number("十八") == 18
    assert ccs._doc_number("二十") == 20
    assert ccs._doc_number("十") == 10
    assert ccs._doc_number("twenty-two") == 22
    assert ccs._doc_number("eighteen") == 18
    assert ccs._doc_number("ninety-nine") == 99
    assert ccs._doc_number("bogus") is None


def test_number_pair_zh_en_mismatch_red(tmp_path):
    """zh 改了数字 en 没跟:#1450/#1576 两案的高发位,配对腿要红。"""
    root = _minimal_repo(tmp_path)
    zh = root / "doc/MANUAL.zh-CN.md"
    text = zh.read_text(encoding="utf-8")
    assert "其余十九家都没有" in text
    zh.write_text(text.replace("其余十九家都没有", "其余二十家都没有"), encoding="utf-8")
    failures = ccs.check(root)
    assert any("数字不一致" in f and "keyed-roster-sentence" in f for f in failures), failures


def test_literal_re_skeleton_missing_red(tmp_path):
    """骨架句式没了(整句重写致捕获组落空)必须红,不许静默缩水。"""
    roster = [{"id": "skeleton-probe", "why": "#2013 测试用假条目",
               "canonical": {"path": "doc/MANUAL.md",
                             "literal": "# IP Radar — User Manual",
                             "text": "# IP Radar — User Manual"},
               "literal_re": r"nonexistent-sentence-([a-z-]+)",
               "mirrors": []}]
    failures = ccs.check(REPO_ROOT, roster)
    assert any("数字槽骨架" in f for f in failures), failures


def test_schema_rejects_skeleton_not_matching_literal():
    roster = [{"id": "bad-skeleton", "why": "#2013 测试",
               "canonical": {"path": "doc/MANUAL.md", "literal": "# IP Radar manual"},
               "literal_re": r"no-such-slot (\d+)", "mirrors": []}]
    problems = ccs.validate_schema(REPO_ROOT, roster)
    assert any("literal_re" in p and "未完整覆盖" in p for p in problems), problems


def test_schema_rejects_skeleton_narrower_than_literal():
    """review-2020-r2 P2-A:骨架只覆盖 literal 前半(fullmatch 落空)也要红——
    否则没被骨架盖住的那截措辞永久失查。"""
    roster = [{"id": "narrow-skeleton", "why": "#2013 测试",
               "canonical": {"path": "doc/MANUAL.md",
                             "literal": "# IP Radar — User Manual",
                             "text": "# IP Radar — User Manual"},
               "literal_re": r"(IP Radar)", "mirrors": []}]
    problems = ccs.validate_schema(REPO_ROOT, roster)
    assert any("未完整覆盖" in p for p in problems), problems


def test_schema_rejects_number_pair_unknown_target():
    roster = [{"id": "lonely-pair", "why": "#2013 测试",
               "canonical": {"path": "doc/MANUAL.md", "literal": "# IP Radar manual"},
               "number_same_as": "no-such-entry", "mirrors": []}]
    problems = ccs.validate_schema(REPO_ROOT, roster)
    assert any("number_same_as" in p and "不存在" in p for p in problems), problems


def test_p1_both_locales_number_change_stays_green(tmp_path):
    """review-2020 P1 ①:双语同步把数字改掉(十九→二十 / nineteen→twenty)
    后 check() 仍绿,ROSTER 不用改——literal 内嵌数字的存在性检查在骨架命中
    且数字可解析时跳过,数字真伪由 check_source_counts 派生腿管。"""
    root = _minimal_repo(tmp_path)
    zh = root / "doc/MANUAL.zh-CN.md"
    zh.write_text(zh.read_text(encoding="utf-8").replace(
        "其余十九家都没有", "其余二十家都没有"), encoding="utf-8")
    en = root / "doc/MANUAL.md"
    en.write_text(en.read_text(encoding="utf-8").replace(
        "the other nineteen carry none", "the other twenty carry none"),
        encoding="utf-8")
    assert ccs.check(root) == []


def test_p1_single_locale_number_change_still_red(tmp_path):
    """review-2020 P1 ②:只改一语的数字仍红(配对腿对账语义不退化)。"""
    root = _minimal_repo(tmp_path)
    en = root / "doc/MANUAL.md"
    en.write_text(en.read_text(encoding="utf-8").replace(
        "the other nineteen carry none", "the other twenty carry none"),
        encoding="utf-8")
    failures = ccs.check(root)
    assert any("数字不一致" in f and "keyed-roster-sentence" in f
               for f in failures), failures


def test_illegal_compound_number_word_unparsable_red(tmp_path):
    """review-2020 P2(复合尾数):「twenty-ten」不是合法数词,解析不了 →
    骨架命中但报红,不再被解析成 30 混过对账。"""
    root = _minimal_repo(tmp_path)
    en = root / "doc/MANUAL.md"
    en.write_text(en.read_text(encoding="utf-8").replace(
        "the other nineteen carry none", "the other twenty-ten carry none"),
        encoding="utf-8")
    failures = ccs.check(root)
    assert any("解析不了" in f for f in failures), failures


def test_doc_number_rejects_illegal_compound_tail():
    assert ccs._doc_number("twenty-ten") is None
    assert ccs._doc_number("twenty-nineteen") is None


def test_schema_rejects_skeleton_without_capture_group():
    """review-2020 P2:schema 拦「无捕获组」的骨架正则,不让 check() 才崩。"""
    roster = [{"id": "no-group", "why": "#2013 测试",
               "canonical": {"path": "doc/MANUAL.md",
                             "literal": "# IP Radar — User Manual",
                             "text": "# IP Radar — User Manual"},
               "literal_re": r"IP Radar", "mirrors": []}]
    problems = ccs.validate_schema(REPO_ROOT, roster)
    assert any("捕获组" in p for p in problems), problems


def test_check_no_capture_group_reds_not_crashes():
    """review-2020 P2:骨架无捕获组时 check() 记一条失败,不抛 AttributeError。"""
    roster = [{"id": "no-group-probe", "why": "#2013 测试",
               "canonical": {"path": "doc/MANUAL.md",
                             "literal": "# IP Radar — User Manual",
                             "text": "# IP Radar — User Manual"},
               "literal_re": r"IP Radar", "mirrors": []}]
    failures = ccs.check(REPO_ROOT, roster)
    assert any("捕获组" in f for f in failures), failures


def test_check_missing_canon_file_reds_not_crashes():
    """review-2020-r2 P2-B:名单条指向不存在的规范文件时 check() 记失败,
    不抛 TypeError(_lines_of 对不存在文件回 None)。"""
    roster = [{"id": "missing-file", "why": "#2013 测试",
               "canonical": {"path": "doc/NO-SUCH-MANUAL.md",
                             "literal": "whatever",
                             "text": "whatever"},
               "literal_re": r"([a-z-]+)", "mirrors": []}]
    failures = ccs.check(REPO_ROOT, roster)
    assert any("数字槽骨架" in f or "已不存在" in f for f in failures), failures


def test_number_pair_real_repo_green():
    """真仓:四条目骨架全命中、zh/en 两对数字相等(与 test_real_repo_green 同闸的专项自证)。"""
    assert ccs.check(REPO_ROOT) == []
