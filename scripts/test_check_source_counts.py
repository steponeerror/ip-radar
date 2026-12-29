"""scripts/check_source_counts.py 的单测(CI 源数字闸,ADR 0018 机器比对腿)。

跑法(仓根): python3 -m pytest scripts/test_check_source_counts.py -q

覆盖矩阵(任务口径):
- 当前仓绿:真实登记表派生口径钉死(eval_excluded/带钥源名集/密钥变量
  等结构性事实)+ 全部入闸文档零错误;源总数/免钥数随加源漂移,断言改 structural
  (公开=登记−eval_excluded 等),不再写死字面量——2026-11-22 判例:写死 60/53
  的版本在九连加源后静默烂了四天,CI 门一直红;
- 文档数字被改后红:代表性比对腿各造一处 fixture 改坏(副本上改,不动真文件),
  含数字腿、带钥源表名集/变量映射腿、zh 行内名单腿;数字腿的句式从
  derive_counts() 现算(源数漂移不再炸夹具),句式本身悬空由激活腿兜住;
- 腿激活钉死(评审 P2):_CHECKS 每条正则必须在真文档上至少命中一次——
  文档改写致正则悬空时,是激活测试红逼更新正则,不是闸面静默缩水;
- 派生面:合成迷你登记表(eval_excluded 减员、带钥×私源重叠、MANAGED 指向
  未注册源、同名重复注册)fail-loud。
"""
import re
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_source_counts as csc   # noqa: E402

REPO = Path(__file__).resolve().parent.parent


# ── 派生面:真实树 ──────────────────────────────────────────────

def test_derive_real_tree_pins_caliber():
    counts = csc.derive_counts()
    # 结构性口径钉死(变更须有意为之):eval_excluded 名单、带钥源名集、
    # 密钥变量数。源总数/免钥数随加源漂移,只断言口径算式不断言字面量。
    assert counts["eval_excluded"] == ["honyport"]   # 口径:公开源 = 登记 − eval_excluded
    assert counts["keyed"] == 9
    assert len(counts["key_envs"]) == 6
    assert counts["keyed_names"] == [
        "abuseipdb", "ip2proxy", "ipinfo_lite", "malwarebazaar",
        "otx", "otx_subscribed", "ransomware_live", "threatfox", "urlhaus"]
    assert counts["public_total"] == len(counts["registered"]) - len(counts["eval_excluded"])
    assert counts["keyless_public"] == counts["public_total"] - len(
        [n for n in counts["keyed_names"] if n not in counts["eval_excluded"]])


def test_real_docs_all_green():
    counts = csc.derive_all()   # 含 #2013 新派生面(证据索引/基础设施过滤)
    errors = []
    for rel in csc.DOC_FILES:
        errors += csc.check_doc(REPO / rel, counts, rel)   # rel=仓根相对路径:子目录腿(svg)按路径命中,不只按文件名
    scan_errors, _stats = csc.scan_repo(REPO, counts)   # #457:通扫层同闸(全部受管文本文件的源数字面量)
    assert errors + scan_errors == []


def test_main_exit_zero_on_current_repo():
    assert csc.main([]) == 0


# ── --json 输出模式(#1075 步骤 2)────────────────────────────────

def test_main_json_real_repo(capsys):
    """--json:退出 0,stdout 一行动态 JSON,键=derive_counts 的键 + cloud_publishers
    + pins(卡 2 U2a #2029 只读底座),数值与派生函数一致;不跑比对(GREEN 行不出现)。"""
    import json
    rc = csc.main(["--json"])
    assert rc == 0
    out = capsys.readouterr()
    data = json.loads(out.out.strip())
    counts = csc.derive_counts()
    for k, v in counts.items():
        assert data[k] == v, (k, data[k], v)
    assert data["cloud_publishers"] == csc.derive_cloud_publishers()
    assert set(data["pins"]) == {"smoke_count", "old_categories",
                                 "old_reliability", "declarers",
                                 "missing_files", "unparsed"}
    assert data["pins"]["smoke_count"] == len(data["registered"])
    assert "GREEN" not in out.out and "RED" not in out.out


def test_main_json_fixture_root(tmp_path, capsys):
    """--json 与 --root 可同时给:夹具树同样出 JSON。"""
    import json
    root = _fixture_root(tmp_path)
    assert csc.main(["--json", "--root", str(root)]) == 0
    data = json.loads(capsys.readouterr().out.strip())
    c = _fixture_counts(root)
    assert data["public_total"] == c["public_total"]
    assert data["keyless_public"] == c["keyless_public"]
    assert data["keyed"] == c["keyed"]
    # 卡 2 U2b:夹具树有钉文件(真仓一致副本)→ missing_files 空、冒烟计数
    # 与夹具登记派生一致;--json 只报告不判定,退出码不受钉面影响。
    assert data["pins"]["missing_files"] == []
    assert data["pins"]["smoke_count"] == len(c["registered"])
    # 卡 2 U3:夹具申报名单是真仓一致副本 → 与真仓派生一致
    assert data["pins"]["declarers"] == csc.read_pins()["declarers"]


def test_main_json_bad_registry_fails_loud(tmp_path, capsys):
    """登记表坏(派生失败)→ stderr 一行、退出 1,不出 JSON。"""
    import json
    root = tmp_path / "repo"
    (root / "backend/ipdb/_sources").mkdir(parents=True)
    (root / "backend/ipdb/_sources/_base.py").write_text("class S:\n    pass\n")
    (root / "backend/ipdb/_tokens.py").write_text("MANAGED = {}\n")
    assert csc.main(["--json", "--root", str(root)]) == 1
    captured = capsys.readouterr()
    assert "登记表派生失败" in captured.err
    with pytest.raises(json.JSONDecodeError):
        json.loads(captured.out.strip())


# ── 派生面:合成迷你登记表 ─────────────────────────────────────

def _mini_tree(tmp_path, *, with_eval_excluded=True, keyed_private=False):
    src = tmp_path / "backend/ipdb/_sources"
    src.mkdir(parents=True)
    (src / "_base.py").write_text("class Source:\n    pass\n")
    (src / "alpha.py").write_text(
        "class Alpha:\n    name = 'alpha'\n    fields = ('city',)\n")
    (src / "beta.py").write_text(
        "class Beta:\n    name = 'beta'\n    fields = ('is_malicious',)\n"
        + ("    eval_excluded = True\n" if with_eval_excluded else ""))
    (src / "gamma.py").write_text(
        "class Gamma:\n    name = 'gamma'\n    fields = ('is_proxy',)\n")
    names = ["gamma"] + (["beta"] if keyed_private else [])
    tokens = tmp_path / "backend/ipdb/_tokens.py"
    tokens.write_text(
        "MANAGED: dict[str, list[str]] = {\n"
        f"    'G_KEY': {names!r},\n"
        "}\n")
    return src, tokens


def test_derive_synthetic(tmp_path):
    src, tokens = _mini_tree(tmp_path)
    c = csc.derive_counts(src, tokens, tmp_path / "no-decls")
    assert c["registered"] == ["alpha", "beta", "gamma"]
    assert c["public_total"] == 2          # beta eval_excluded 不入公开口径
    assert c["keyed"] == 1
    assert c["keyless_public"] == 1


def test_derive_keyed_eval_excluded_overlap(tmp_path):
    """带钥源同时 eval_excluded → 免钥公开数只扣公开侧的带钥源。"""
    src, tokens = _mini_tree(tmp_path, keyed_private=True)
    c = csc.derive_counts(src, tokens, tmp_path / "no-decls")
    assert c["public_total"] == 2
    assert c["keyed"] == 2                 # keyed 名单 = MANAGED 全展平(gamma+beta)
    assert c["keyless_public"] == 1        # 公开侧带钥只 gamma;beta 不在公开侧


def test_derive_managed_ghost_fails_loud(tmp_path):
    src, tokens = _mini_tree(tmp_path)
    tokens.write_text("MANAGED = {'G_KEY': ['ghost']}\n")
    with pytest.raises(ValueError, match="未注册源"):
        csc.derive_counts(src, tokens, tmp_path / "no-decls")


def test_derive_duplicate_name_fails_loud(tmp_path):
    src, tokens = _mini_tree(tmp_path)
    (src / "dup.py").write_text(
        "class Dup:\n    name = 'alpha'\n    fields = ('x',)\n")
    with pytest.raises(ValueError, match="重复注册"):
        csc.derive_counts(src, tokens, tmp_path / "no-decls")


# ── 比对面:改坏必红(fixture 副本,不动真文件) ─────────────────

def _mutated_copy(tmp_path, rel, pattern, repl, counts=None):
    """真文档副本上做一处替换,返回 check_doc 错误列表。"""
    counts = counts or csc.derive_all()   # 含 #2013 新派生面(MANUAL/GLOSSARY 新腿要吃)
    text = (REPO / rel).read_text(encoding="utf-8")
    new, n = re.subn(pattern, repl, text, count=1)
    assert n == 1, f"fixture 替换未命中: {rel} {pattern}"
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(new, encoding="utf-8")
    return csc.check_doc(p, counts, rel)   # rel=仓根相对路径:子目录文档的腿按路径命中(不传则静默全跳)


def test_readme_en_total_flipped_red(tmp_path):
    c = csc.derive_counts()
    errs = _mutated_copy(tmp_path, "README.md",
                         rf"Pull {c['public_total']} public sources",
                         f"Pull {c['public_total'] + 1} public sources")
    assert any(":1:" in e or "公开源总数" in e for e in errs), errs


def test_readme_en_keyed_and_keys_flipped_red(tmp_path):
    errs = _mutated_copy(
        tmp_path, "README.md",
        r"the 9 keyed sources \(they share 6 keys",
        "the 8 keyed sources (they share 6 keys")
    assert any("带钥源数" in e for e in errs), errs
    assert any("密钥变量数" in e for e in errs), errs


def test_readme_keyed_table_row_dropped_red(tmp_path):
    errs = _mutated_copy(tmp_path, "README.md",
                         r"\| threatfox / urlhaus / malwarebazaar \| `ABUSECH_AUTH_KEY`[^|]*\|[^|]*\|\n",
                         "")
    assert any("带钥源表名集不符" in e for e in errs), errs


def test_readme_keyed_table_var_drift_red(tmp_path):
    errs = _mutated_copy(tmp_path, "README.md",
                         r"\| abuseipdb \| `ABUSEIPDB_API_KEY`",
                         "| abuseipdb | `STALE_KEY`")
    assert any("变量应为" in e for e in errs), errs


def test_readme_zh_inline_name_list_drift_red(tmp_path):
    errs = _mutated_copy(
        tmp_path, "README.zh-CN.md",
        r"ipinfo_lite / abuseipdb / otx / otx_subscribed /",
        "ipinfo_lite / abuseipdb / otx /")
    assert any("行内带钥源名单" in e for e in errs), errs


def test_manual_en_fraction_flipped_red(tmp_path):
    c = csc.derive_counts()
    errs = _mutated_copy(
        tmp_path, "doc/MANUAL.md",
        rf"\({c['keyless_public']} of the {c['public_total']} sources\)",
        f"({c['keyless_public'] - 1} of the {c['public_total'] + 1} sources)")
    assert any("免钥公开源数" in e for e in errs)
    assert any("公开源总数" in e for e in errs)


def test_manual_en_word_number_flipped_red(tmp_path):
    errs = _mutated_copy(tmp_path, "doc/MANUAL.md",
                         r"The nine keyed sources", "The eight keyed sources")
    assert any("(数词)" in e for e in errs), errs


def test_manual_zh_counts_flipped_red(tmp_path):
    c = csc.derive_counts()
    errs = _mutated_copy(
        tmp_path, "doc/MANUAL.zh-CN.md",
        rf"（{c['public_total']} 个源中的 {c['keyless_public']} 个）",
        f"（{c['public_total'] + 1} 个源中的 {c['keyless_public'] - 1} 个）")
    assert len([e for e in errs if "公开源总数" in e or "免钥公开源数" in e]) == 2, errs


def test_manual_zh_word_number_flipped_red(tmp_path):
    errs = _mutated_copy(tmp_path, "doc/MANUAL.zh-CN.md",
                         r"九个 key 源", "八个 key 源")
    assert any("(数词)" in e for e in errs), errs


def test_context_token_entry_flipped_red(tmp_path):
    errs = _mutated_copy(tmp_path, "doc/CONTEXT.md", r"共 6 key 9 行", "共 5 key 8 行")
    assert any("密钥变量数/带钥源数" in e for e in errs), errs


# ── 通扫层(#457):全部受管文本文件里的源数字面量 ─────────────

def _fixture_root(tmp_path, *, with_declarations=True):
    """真仓受管面最小副本:登记表 + 全部 DOC_FILES(子目录腿要父目录)。

    #1798 T2 批 1:仓内 sources.d 声明也是登记面,缺省一起拷,
    _fixture_counts 才与真仓派生同底册;声明腿测试自建 sources.d,
    传 with_declarations=False 维持「sources.d 由测试自管」的原假设。"""
    root = tmp_path / "repo"
    (root / "backend/ipdb/_sources").mkdir(parents=True)
    shutil.copytree(REPO / "backend/ipdb/_sources",
                    root / "backend/ipdb/_sources", dirs_exist_ok=True)
    if with_declarations and (REPO / "backend/ipdb/sources.d").is_dir():
        shutil.copytree(REPO / "backend/ipdb/sources.d",
                        root / "backend/ipdb/sources.d", dirs_exist_ok=True)
    shutil.copy(REPO / "backend/ipdb/_tokens.py",
                root / "backend/ipdb/_tokens.py")
    for rel in csc.DOC_FILES:
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)   # 子目录腿(svg)需父目录
        shutil.copy(REPO / rel, dst)
    # 卡 2 U2b(#2029):默认门连钉一起比,夹具树要有钉文件(与登记表一致的
    # 真仓副本),否则所有期望退 0 的夹具测试都会红在「钉面文件缺失」。
    for rel in csc.PIN_FILES:
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / rel, dst)
    return root


def _fixture_counts(root):
    return csc.derive_counts(root / "backend/ipdb/_sources",
                             root / "backend/ipdb/_tokens.py",
                             root / "backend/ipdb/sources.d")


def test_scan_svg_digit_flip_red_on_both_layers(tmp_path):
    """#457 验收:svg 的 70 改回 29 → 旧腿与通扫都红(各至少一条)。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    svg = root / "assets/social-preview.svg"
    text = svg.read_text(encoding="utf-8")
    assert f"{c['public_total']} sources" in text
    svg.write_text(text.replace(f"{c['public_total']} sources", "29 sources"),
                   encoding="utf-8")
    doc_errs = csc.check_doc(svg, c, "assets/social-preview.svg")
    assert any("公开源总数" in e for e in doc_errs), doc_errs   # 旧腿
    scan_errs, _stats = csc.scan_repo(root, c)
    assert any(e.startswith("assets/social-preview.svg:") and "通扫" in e
               for e in scan_errs), scan_errs   # 通扫层
    assert csc.main(["--root", str(root)]) == 1


def test_scan_new_unlisted_file_wrong_number_red(tmp_path):
    """#457 验收:不在任何名单的新文件写错数 → 红,报出该文件(#451 漏网形状)。"""
    root = _fixture_root(tmp_path)
    new = root / "integrations/newtool/README.md"
    new.parent.mkdir(parents=True)
    new.write_text("ipradar ships 29 fused public feeds for your SIEM.\n",
                   encoding="utf-8")
    errs, _stats = csc.scan_repo(root, _fixture_counts(root))
    assert any(e.startswith("integrations/newtool/README.md:") for e in errs), errs
    assert csc.main(["--root", str(root)]) == 1


def test_scan_new_unlisted_file_derived_number_green(tmp_path):
    """#457 验收:同一新文件写登记表派生数 → 绿。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    new = root / "integrations/newtool/README.md"
    new.parent.mkdir(parents=True)
    new.write_text(f"ipradar ships {c['public_total']} fused public feeds"
                   " for your SIEM.\n", encoding="utf-8")
    errs, stats = csc.scan_repo(root, c)
    assert errs == [], errs
    assert stats["hits"] >= 1   # 新文件的合规命中计入(夹具真文档另有自己的命中)
    assert csc.main(["--root", str(root)]) == 0


def test_scan_approx_numbers_not_hits(tmp_path):
    """#457 验收:近似数(~ / 约 前缀)不算命中,数字与派生集无关也绿——
    用 99 自证:若近似规则失效,99 ∉ 派生集必红。"""
    root = _fixture_root(tmp_path)
    base = csc.scan_repo(root, _fixture_counts(root))[1]["approx"]   # 夹具真文档自带的近似命中(ziyadnz 等)
    new = root / "integrations/newtool/README.md"
    new.parent.mkdir(parents=True)
    new.write_text("aggregates ~10 public feeds per day\n"
                   "把约 10 个公开源聚成清单\n"
                   "~99 public feeds reported\n"
                   "约 99 个公开源被聚合\n", encoding="utf-8")
    errs, stats = csc.scan_repo(root, _fixture_counts(root))
    assert errs == [], errs
    assert stats["approx"] == base + 4   # 新文件恰好 4 处:英文两处 + 中文两处,中文正则坏了这里就少 2


def test_scan_phrase_exception_excises_only_the_phrase(tmp_path):
    """说法级例外只剔该说法的匹配段:同一行里其余字面量照红。
    例外说法和错数放同一行——实现若退化成「含例外说法的整行跳过」,这里就不报了。"""
    root = _fixture_root(tmp_path)
    base = csc.scan_repo(root, _fixture_counts(root))[1]["excised"]   # 夹具里 GLOSSARY 自带的一处
    model = root / "backend/ipdb/_eval/model.py"   # 路径在说法级例外表里
    model.parent.mkdir(parents=True)
    model.write_text(
        "fountain_suspect: bool = False  # >=2 sources ~fully contained (was 37 sources)\n",
        encoding="utf-8")
    errs, stats = csc.scan_repo(root, _fixture_counts(root))
    assert len(errs) == 1 and errs[0].startswith("backend/ipdb/_eval/model.py:1:") \
        and "文档写 37" in errs[0], errs
    assert stats["excised"] == base + 1   # 被例外剔掉的段有计数,不从输出里消失


def test_scan_zh_literal_shebang_script_and_build_output(tmp_path):
    r"""三条规则各有一个「改坏会红」的钉,外加日期复合词的根治:
    - backend/ 下新 .md 写「29 个公开情报源」→ 红(钉住中文正则,和 backend/ 没被排除);
    - integrations/newtool/custom-tool(无后缀、首行 #!)写「29 fused public feeds」→ 红
      (#451 漏网的就是这种集成脚本的头注);
    - frontend/dist/app.js(构建产物)写「29 sources」→ 不报(CI 在门步前把 frontend-dist 产物
      下载到这里,第三方打包结果不是本仓文档);
    - 「2026-10-17 sources-redesign」不被读成「17 sources」(靠正则里的 (?<!\d-),不走例外表)。"""
    root = _fixture_root(tmp_path)
    # 卡 2 U2b:夹具树已带钉文件,backend/tests 目录已存在
    (root / "backend/tests").mkdir(parents=True, exist_ok=True)
    (root / "backend/tests/notes.md").write_text("本项目现在汇 29 个公开情报源。\n", encoding="utf-8")
    tool = root / "integrations/newtool/custom-tool"
    tool.parent.mkdir(parents=True)
    tool.write_text("#!/bin/sh\n# ships 29 fused public feeds\n", encoding="utf-8")
    (root / "frontend/dist").mkdir(parents=True)
    (root / "frontend/dist/app.js").write_text("var s = '29 sources';\n", encoding="utf-8")
    (root / "integrations/newtool/HISTORY.md").write_text(
        "since 2026-10-17 sources-redesign the pool grew\n", encoding="utf-8")
    errs, _stats = csc.scan_repo(root, _fixture_counts(root))
    assert sorted(e.split(":")[0] for e in errs) == [
        "backend/tests/notes.md", "integrations/newtool/custom-tool"], errs
    assert all("文档写 29" in e for e in errs), errs


def test_scan_zh_keyed_modifier(tmp_path):
    """中文正则认「N 个密钥源 / N 个 key 源 / N 个数据源」:写对绿,写错红。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    doc = root / "integrations/newtool/README.zh-CN.md"
    doc.parent.mkdir(parents=True)
    doc.write_text(f"要开 {c['keyed']} 个密钥源,先把 {c['keyed']} 个 key 源的密钥写进 .env;"
                   f"另有 {c['keyless_public']} 个数据源免密钥。\n", encoding="utf-8")
    assert csc.scan_repo(root, c) == ([], csc.scan_repo(root, c)[1])
    doc.write_text(doc.read_text(encoding="utf-8").replace(
        f"{c['keyed']} 个密钥源", f"{c['keyed'] + 1} 个密钥源"), encoding="utf-8")
    errs, _stats = csc.scan_repo(root, c)
    assert len(errs) == 1 and errs[0].startswith("integrations/newtool/README.zh-CN.md:1:") \
        and f"文档写 {c['keyed'] + 1}" in errs[0], errs


def test_scan_zh_gong_prefixed_compact_count(tmp_path):
    r"""修批 P1-1(存量 S-7 同病):「共N个源」——汉字直贴数词、无空格形态。
    旧后顾 (?<![\w.]) 因 \w 含汉字整句脱靶;后顾改窄后命中并与登记表派生集比对:
    一致绿,不一致红。红例的错数取派生集最大值 +1,保证不在派生集里。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    doc = root / "integrations/newtool/README.zh-CN.md"
    doc.parent.mkdir(parents=True)
    doc.write_text(f"共{c['public_total']}个源在册。\n", encoding="utf-8")
    errs, stats = csc.scan_repo(root, c)
    assert errs == [], errs
    assert stats["hits"] >= 1   # 形态确实命中了,不是靠没扫到而绿
    allowed = {c["public_total"], len(c["registered"]), c["keyed"],
               c["keyless_public"], len(c["key_envs"])}
    wrong = max(allowed) + 1
    doc.write_text(f"共{wrong}个源在册。\n", encoding="utf-8")
    errs, _stats = csc.scan_repo(root, c)
    assert (len(errs) == 1 and "通扫" in errs[0]
            and errs[0].startswith("integrations/newtool/README.zh-CN.md:1:")
            and f"文档写 {wrong}" in errs[0]), errs


def test_scan_zh_pure_local_modifier(tmp_path):
    """#1410:中文正则认「N 个纯本地情报源」:写对绿,写错红。
    旧正则「纯本地」卡在「个」和「源」之间零命中,该句一直静默脱靶。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    doc = root / "integrations/newtool/README.zh-CN.md"
    doc.parent.mkdir(parents=True)
    base = csc.scan_repo(root, c)[1]["hits"]   # 夹具真文档自带的命中
    doc.write_text(f"本引擎融合 {c['public_total']} 个纯本地情报源。\n", encoding="utf-8")
    errs, stats = csc.scan_repo(root, c)
    assert errs == [], errs
    assert stats["hits"] == base + 1   # 新句确实命中了,不是靠没扫到而绿
    allowed = {c["public_total"], len(c["registered"]), c["keyed"],
               c["keyless_public"], len(c["key_envs"])}
    wrong = max(allowed) + 1
    doc.write_text(f"本引擎融合 {wrong} 个纯本地情报源。\n", encoding="utf-8")
    errs, _stats = csc.scan_repo(root, c)
    assert (len(errs) == 1 and "通扫" in errs[0]
            and errs[0].startswith("integrations/newtool/README.zh-CN.md:1:")
            and f"文档写 {wrong}" in errs[0]), errs


def test_scan_issue_number_hash_prefix_not_source_count(tmp_path):
    """#1336:数词前紧跟井号 = 票号 / PR 号,不算源数。

    案底 = 5423b58a5:注释里写「#1062 sources」被通扫层当文档源数红,
    实现者被迫改成「工单 1062 给源列表排序」过门;修门本身,票号照写。
    旧正则(去 #1336 的后顾)确实误收,用 pattern 派生钉住防静默回退;
    真阳性(无井号前缀)照红。红例错数取派生集最大值 + 1。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    old_en = re.compile(csc.BROAD_EN.pattern.replace("(?<!#)", ""), csc.BROAD_EN.flags)
    old_zh = re.compile(csc.BROAD_ZH.pattern.replace("(?<!#)", ""), csc.BROAD_ZH.flags)
    assert old_en.search("工单 #1062 sources 列表排序改了") is not None
    assert old_zh.search("见票 #1062个源") is not None
    doc = root / "integrations/newtool/README.md"
    doc.parent.mkdir(parents=True)
    base = csc.scan_repo(root, c)[1]["hits"]   # 夹具真文档自带的命中
    doc.write_text("工单 #1062 sources 列表排序改了;见票 #1062个源相关。\n",
                   encoding="utf-8")
    errs, stats = csc.scan_repo(root, c)
    assert errs == [], errs
    assert stats["hits"] == base   # 两处票号都不算命中,不是靠放行而绿
    assert csc.main(["--root", str(root)]) == 0
    # 真阳性仍红:同样数字去掉井号前缀就是源数字面量
    allowed = {c["public_total"], len(c["registered"]), c["keyed"],
               c["keyless_public"], len(c["key_envs"])}
    wrong = max(allowed) + 1
    doc.write_text(f"登记了 {wrong} sources;共{wrong}个源在册。\n", encoding="utf-8")
    errs, _stats = csc.scan_repo(root, c)
    assert len(errs) == 2 and all(f"文档写 {wrong}" in e for e in errs), errs


def test_scan_en_noun_modifier_intel_and_data(tmp_path):
    """#1418 缺口一:英文通扫补名词修饰槽(intel / data)。
    判例 = GitHub About 文案「79 public intel sources」(scripts/test_sync_github_about.py
    夹具,同票给它登说法级例外):旧正则形容词槽后直跳 sources/feeds,intel/data
    卡在中间整句零命中 = 静默脱靶(宁少算不许脱靶面静默,同 #1410 中文「纯本地」判例)。
    旧正则确实不命中,用 pattern 派生钉住防静默回退;写对绿(hits 前进,不是没扫到),
    写错红。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    old_en = re.compile(
        csc.BROAD_EN.pattern.replace(r"(?:(?:intel|data)\s+)?", ""),
        csc.BROAD_EN.flags)
    assert old_en.search("fused from 79 public intel sources") is None
    doc = root / "integrations/newtool/README.md"
    doc.parent.mkdir(parents=True)
    base = csc.scan_repo(root, c)[1]["hits"]   # 夹具真文档自带的命中
    doc.write_text(f"Fuses {c['public_total']} public intel sources "
                   f"and {c['keyless_public']} data sources.\n", encoding="utf-8")
    errs, stats = csc.scan_repo(root, c)
    assert errs == [], errs
    assert stats["hits"] == base + 2   # 两个名词修饰槽都命中,不是靠没扫到而绿
    allowed = {c["public_total"], len(c["registered"]), c["keyed"],
               c["keyless_public"], len(c["key_envs"])}
    wrong = max(allowed) + 1
    doc.write_text(f"Fuses {wrong} public intel sources "
                   f"and {wrong} data sources.\n", encoding="utf-8")
    errs, _stats = csc.scan_repo(root, c)
    assert (len(errs) == 2
            and all("通扫" in e and f"文档写 {wrong}" in e for e in errs)), errs


@pytest.mark.parametrize("whitelisted", list(csc.SCAN_DOC_REPO_INCLUDE))
def test_scan_doc_repo_whitelist_penetration(tmp_path, whitelisted):
    """#1418 缺口二:嵌套文档仓 docs/ 整目录排除保留,但两份现值文档
    (docs/CODEMAP.md 与 docs/tech-debt-index.md)经显式路径白名单穿透入闸
    (#1428 评审 P2-5 起按 SCAN_DOC_REPO_INCLUDE 参数化,两条路径都钉);
    docs 其余(历史报告/评审,数字随当时纪元冻结)照旧排除。"""
    # 白名单只收 docs/ 顶层文件:scan_repo 在 rel_dir == "docs" 时剪光子目录,
    # 路径若写成子目录文件会被静默挡在扫描面外,这条断言钉住约束(#1428 评审 P2-5)
    assert "/" not in whitelisted.removeprefix("docs/"), whitelisted
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    docs = root / "docs"
    docs.mkdir()
    (docs / ".git").mkdir()   # 穿透腿只认真文档仓(#1474):docs/.git 在场才通电
    # 白名单全部先落对数件(#1428 评审 P2-4 起 docs/.git 在场而白名单缺席会判红):
    # 被参数化的那份后面逐场景覆写,其余保持对数
    for rel in csc.SCAN_DOC_REPO_INCLUDE:
        (docs / rel.removeprefix("docs/")).write_text(
            f"后端聚合 {c['public_total']} 个公开情报源。\n", encoding="utf-8")
    whitelisted_doc = docs / whitelisted.removeprefix("docs/")
    base = csc.scan_repo(root, c)[1]["hits"]   # 两份白名单都在场且对数,无错
    n_docs = len(csc.SCAN_DOC_REPO_INCLUDE)
    # 白名单文件:写对 = 绿且确实命中(不是靠排除而绿),穿透计数可见
    errs, stats = csc.scan_repo(root, c)
    assert errs == [], errs
    assert stats["hits"] == base
    assert stats["doc_repo_penetrated"] == n_docs   # #1428 评审 P2-4:穿透计数可见
    # 白名单文件:写错 = 红,带 file:line 前缀
    wrong = max(c["public_total"], len(c["registered"])) + 1
    whitelisted_doc.write_text(f"后端聚合 {wrong} 个公开情报源。\n", encoding="utf-8")
    errs, _stats = csc.scan_repo(root, c)
    assert (len(errs) == 1 and errs[0].startswith(f"{whitelisted}:1:")
            and f"文档写 {wrong}" in errs[0]), errs
    # docs 子目录(历史报告)照旧排除:写错数也不红、不计数(白名单文件先改回对数)
    whitelisted_doc.write_text(f"后端聚合 {c['public_total']} 个公开情报源。\n", encoding="utf-8")
    sub = docs / "reports"
    sub.mkdir()
    (sub / "old.md").write_text(f"当时共 {wrong} 个公开情报源。\n", encoding="utf-8")
    errs, stats = csc.scan_repo(root, c)
    # 子目录历史件写错数不红不计数;穿透计数 = 白名单总份数
    assert errs == [] and stats["hits"] == base, (errs, stats["hits"])
    assert stats["doc_repo_penetrated"] == n_docs


def test_scan_doc_repo_include_missing_file_red(tmp_path):
    """#1428 评审 P2-4:主检出场景(docs/.git 在场,真嵌套文档仓)白名单文件
    缺席 = 比对面悄悄收缩,判红报「白名单文件缺失」;CI 与工作树没有 docs
    目录,不触发。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    # 没有 docs 目录(CI / 工作树):不红
    assert csc.scan_repo(root, c)[0] == []
    # 真文档仓(docs/.git 在场)但白名单文件缺席:红,报白名单文件缺失
    (root / "docs" / ".git").mkdir(parents=True)
    errs, stats = csc.scan_repo(root, c)
    assert (len(errs) == len(csc.SCAN_DOC_REPO_INCLUDE)
            and all("白名单文件缺失" in e for e in errs)), errs
    assert stats["doc_repo_penetrated"] == 0   # 缺档时 N=0 看得见


def test_scan_doc_repo_without_git_no_missing_red(tmp_path):
    """#1474:工作树里 ops 测试凭空写出的 docs/(无 docs/.git)不是嵌套文档仓
    ——穿透腿不判红,台账类工件不再让 pytest scripts 假红(#1450/#1452 两踩)。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    (root / "docs" / "ops").mkdir(parents=True)
    (root / "docs" / "ops" / "ledger.md").write_text(
        "台账工件,与源数无关。\n", encoding="utf-8")
    # 白名单缺席 + 非 docs/ops 工件在场:不红(穿透腿未通电)
    errs, stats = csc.scan_repo(root, c)
    assert errs == [] and stats["doc_repo_penetrated"] == 0, errs


def test_exception_table_hygiene(monkeypatch):
    """例外表卫生闸:缺原因 / 含「待查」/ 正则编不过即红(防未决条目混入)。"""
    assert csc.exception_table_problems() == []
    monkeypatch.setattr(csc, "SCAN_FILE_EXCEPTIONS",
                        {**csc.SCAN_FILE_EXCEPTIONS, "somewhere/doc.md": ""})
    assert any("缺原因" in p for p in csc.exception_table_problems())
    monkeypatch.setattr(csc, "SCAN_FILE_EXCEPTIONS",
                        {**csc.SCAN_FILE_EXCEPTIONS, "somewhere/doc.md": "待查"})
    assert any("待查" in p for p in csc.exception_table_problems())
    monkeypatch.setattr(
        csc, "SCAN_PHRASE_EXCEPTIONS",
        {**csc.SCAN_PHRASE_EXCEPTIONS, "somewhere/doc.md": ((r"\\d+ sources", ""),)})
    assert any("缺原因" in p for p in csc.exception_table_problems())
    monkeypatch.setattr(
        csc, "SCAN_PHRASE_EXCEPTIONS",
        {**csc.SCAN_PHRASE_EXCEPTIONS, "somewhere/doc.md": ((r"[unclosed", "有原因"),)})
    assert any("编译失败" in p for p in csc.exception_table_problems())   # 正则要真编不过才走到这条分支


def test_main_red_on_hygiene_problem(monkeypatch, capsys):
    """例外表有卫生问题时 main() 必须红(即使扫描本身全绿),并单列标题——
    2026-11-26 监督者折入评审意见时把 return 1 挪错过一次:有扫描错误、没卫生问题时
    竟然落到 GREEN。这条测试钉住两条出口都通向红。"""
    monkeypatch.setattr(csc, "SCAN_FILE_EXCEPTIONS",
                        {**csc.SCAN_FILE_EXCEPTIONS, "somewhere/doc.md": ""})
    assert csc.main([]) == 1
    out = capsys.readouterr().out
    assert "通扫例外表卫生问题(1 处)" in out and "GREEN" not in out, out[-400:]
    assert "文档源数字与登记表不符" not in out, out[-400:]   # 扫描本身没有错,不套那个标题


def test_exception_targets_exist_on_real_repo():
    """例外表指向的文件必须在真仓在场(防过期条目静默挂表)。"""
    for rel in csc.SCAN_FILE_EXCEPTIONS:
        assert (REPO / rel).is_file(), rel
    for rel, entries in csc.SCAN_PHRASE_EXCEPTIONS.items():
        assert (REPO / rel).is_file(), rel
        text = (REPO / rel).read_text(encoding="utf-8")
        for pat, _reason in entries:
            assert re.search(pat, text), f"说法级例外已失活(文件里不再命中):{rel} {pat!r}" \
                "——原文改掉后要把这条例外删掉,免得它悄悄放过以后新写的句子"


# ── 出版商数腿(#883):cloud_ranges._FEEDS 派生数对 README*/MANUAL*/CONTEXT* ──

def test_derive_cloud_publishers_real_tree_pins_caliber():
    """真树派生 = 8(#823 后的 _FEEDS 表)。钉字面量是本腿的存在意义:表加一行
    而文档没跟着改时,先让这里红,逼人回改文档措辞(2026-11-22 判例的反面:
    派生数钉不钉取决于它是闸的保护对象,公开源总数漂移属正常加源、不钉)。"""
    assert csc.derive_cloud_publishers() == 8


def test_derive_cloud_publishers_synthetic(tmp_path):
    src = tmp_path / "backend/ipdb/_sources"
    src.mkdir(parents=True)
    # 条目含函数引用(真表形状,非字面量),按结构数顶层元组元素:
    (src / "cloud_ranges.py").write_text(
        "_FEEDS = (\n"
        "    ('A', _fa, _pa, 'a.json', 0.95, 7),\n"
        "    ('B', _fb, _pb, 'b.json', 0.95, 7),\n"
        ")\n")
    assert csc.derive_cloud_publishers(src) == 2
    # 表改名/改形态 = fail-loud,不静默退出:
    (src / "cloud_ranges.py").write_text("OTHER = (1, 2)\n")
    with pytest.raises(ValueError, match="未找到 _FEEDS"):
        csc.derive_cloud_publishers(src)
    (src / "cloud_ranges.py").write_text("_FEEDS = ('A', 'B')\n")
    with pytest.raises(ValueError, match="首格必须是 provider 名字符串常量"):
        csc.derive_cloud_publishers(src)
    # 修批 S-1:第二处绑定(_FEEDS += / 二次赋值)→ raise,不静默漏算:
    (src / "cloud_ranges.py").write_text(
        "_FEEDS = (('A', _fa, _pa, 'a.json', 0.95, 7),)\n"
        "_FEEDS += (('B', _fb, _pb, 'b.json', 0.95, 7),)\n")
    with pytest.raises(ValueError, match="增量赋值"):
        csc.derive_cloud_publishers(src)
    # 修批 S-1:第二处普通绑定 → raise,不静默漏算:
    (src / "cloud_ranges.py").write_text(
        "_FEEDS = (('A', _fa, _pa, 'a.json', 0.95, 7),)\n"
        "_FEEDS = (('B', _fb, _pb, 'b.json', 0.95, 7),)\n")
    with pytest.raises(ValueError, match="第二处绑定"):
        csc.derive_cloud_publishers(src)
    # 修批 S-1:provider 名重复 → raise(重名时 len(_FEEDS) 是 feed 数不是出版商数):
    (src / "cloud_ranges.py").write_text(
        "_FEEDS = (\n"
        "    ('A', _fa, _pa, 'a.json', 0.95, 7),\n"
        "    ('A', _fb, _pb, 'b.json', 0.95, 7),\n"
        ")\n")
    with pytest.raises(ValueError, match="provider 名重复"):
        csc.derive_cloud_publishers(src)


def test_publisher_leg_green_on_real_docs_and_active():
    """真仓绿(PR #878 已把文字改成 eight/八);且四类措辞都在真文档至少命中
    一次——正则写错致本腿从上线起就哑,这条先红(激活钉,同
    test_all_check_legs_active_on_real_docs 的口径)。"""
    n = csc.derive_cloud_publishers()
    assert csc.check_publisher_docs(REPO, n) == []
    for rx in csc.PUBLISHER_PATTERNS:
        hits = [ln for rel in csc.PUBLISHER_DOC_FILES
                for ln in (REPO / rel).read_text(encoding="utf-8").splitlines()
                if rx.search(ln)]
        assert hits, f"出版商措辞正则 {rx.pattern!r} 在真文档零命中(腿已哑)"


def test_publisher_leg_wrong_number_red_and_right_green(tmp_path):
    """临时文档写 five → 红(报 file:line + 原句);写 eight → 绿。
    英数词/中数词/feeds 变体各钉一处。"""
    doc = tmp_path / "README.md"
    doc.write_text(
        "- five cloud providers' hosting ranges\n"
        "- Eight publisher feeds behind one source\n"   # 写对的变体:不报
        "- 五家云厂商托管网段\n"
        "- the big three CDNs' edges\n"   # 非数字出版商指称:不在本腿范围,不报
        "- 约 9 家云厂商\n"                # 近似数前缀带错数:放行(修批 P2-1——
        "- ~nine cloud providers\n",        #   数字对时删 APPROX_PREFIX 也绿,钉不住;
        encoding="utf-8")                   #   错数 + 前缀仍绿才证明前缀分支在比对前生效
    errs = csc.check_publisher_docs(tmp_path, 8)
    assert len(errs) == 2, errs
    assert all(e.startswith("README.md:") and "云出版商数" in e and "原句" in e
               for e in errs), errs
    assert all("文档写 5" in e for e in errs), errs   # five / 五 → 5;写对的 eight 不报
    doc.write_text(doc.read_text(encoding="utf-8")
                   .replace("five cloud providers", "eight cloud providers")
                   .replace("五家云厂商", "八家云厂商")
                   + "内置八家云厂商托管网段\n"       # 修批 P1-1:句中位置(数词前是汉字)
                   + "八家各一份订阅文件(feed)\n"       # 修批 P1-2:第四类措辞(真句在 MANUAL.zh-CN.md 附录 vps_geofeeds 行)
                   + "Eight Cloud Providers\n",        # 修批 S-3:模式一大写形态(IGNORECASE 才命中)
                   encoding="utf-8")
    assert csc.check_publisher_docs(tmp_path, 8) == []


def test_publisher_leg_all_variant_phrasings_red(tmp_path):
    """四类措辞的其余变体:providers 单数/复数、publishers 单数、数字形态、
    中文数字紧密连写(「8家」「八家」不带空格)、句中位置(修批 P1-1:
    数词直贴汉字)、第四类错数(修批 P1-2)、带数单数(修批 S-3)。"""
    variants = [
        "9 cloud providers ship ranges",
        "9 cloud providers' edges",
        "9 cloud provider ships ranges",   # 修批 S-3:带数单数,数字≠8 → 红
        "a cloud publisher ships ranges",   # 数词读不出 → 「不是数词」也红
        "9 publisher feeds behind one source",
        "9家云厂商在列",
        "九家云厂商在列",
        "内置九家云厂商托管网段",           # 修批 P1-1:句中位置,旧后顾 (?<![\w.]) 整句脱靶
        "九家各一份订阅文件",               # 修批 P1-2:第四类措辞错数
    ]
    for phrase in variants:
        doc = tmp_path / "README.md"
        doc.write_text(phrase + "\n", encoding="utf-8")
        errs = csc.check_publisher_docs(tmp_path, 8)
        assert len(errs) == 1 and "云出版商数" in errs[0], (phrase, errs)


def test_publisher_leg_table_grows_docs_stale_red(tmp_path, monkeypatch):
    """出版商表加一行(第 9 家)而临时文档仍写 eight → 红。monkeypatch 改派生数,
    不动真表——main 的调用形状就是「derive → check」,patch 在同一缝上。"""
    doc = tmp_path / "README.md"
    doc.write_text("eight cloud publishers' hosting ranges\n", encoding="utf-8")
    monkeypatch.setattr(csc, "derive_cloud_publishers",
                        lambda sources_dir=None: 9)
    errs = csc.check_publisher_docs(
        tmp_path, csc.derive_cloud_publishers(tmp_path / "backend/ipdb/_sources"))
    assert len(errs) == 1 and "_FEEDS 表派生 9" in errs[0] and "文档写 8" in errs[0], errs


def test_publisher_leg_phrase_and_file_exceptions(tmp_path, monkeypatch):
    """修批 P2-3:例外机制在本腿生效(同一张通扫表,不另立一套)。说法级只剔
    匹配段,文件级整档跳过;先证无例外时同样句子红,防夹具漂移假绿。"""
    doc = tmp_path / "README.md"
    doc.write_text("five cloud providers' hosting ranges\n", encoding="utf-8")
    assert csc.check_publisher_docs(tmp_path, 8) != []   # 无例外:错数红
    monkeypatch.setattr(csc, "SCAN_PHRASE_EXCEPTIONS",
                        {"README.md": ((r"five cloud providers", "修批 P2-3 测试例外"),)})
    assert csc.check_publisher_docs(tmp_path, 8) == []   # 说法级:剔段后绿
    monkeypatch.setattr(csc, "SCAN_FILE_EXCEPTIONS",
                        {"README.md": "修批 P2-3 测试例外"})
    doc.write_text("nine cloud providers' hosting ranges\n", encoding="utf-8")
    assert csc.check_publisher_docs(tmp_path, 8) == []   # 文件级:整档跳过,错数也绿


def test_main_red_when_publisher_table_grows(tmp_path, capsys):
    """端到端:夹具树里 _FEEDS 加一行假条目(不动真表),全部文档照抄真仓
    (写着 eight)→ main 红,报出版商数错位。"""
    root = _fixture_root(tmp_path)
    cr = root / "backend/ipdb/_sources/cloud_ranges.py"
    text = cr.read_text(encoding="utf-8")
    new = text.replace("_FEEDS = (\n",
                       "_FEEDS = (\n"
                       "    (\"GhostCloud\", None, None, \"ghost.json\", 0.95, 7),\n",
                       1)
    assert new != text, "夹具替换未命中 _FEEDS"
    cr.write_text(new, encoding="utf-8")
    assert csc.main(["--root", str(root)]) == 1
    assert "云出版商数" in capsys.readouterr().out   # 修批 P2-3:红因确是出版商腿,不是夹具别的腿假红


def test_missing_doc_file_fails_loud(tmp_path):
    root = _fixture_root(tmp_path)
    (root / "doc/CONTEXT.md").unlink()
    assert csc.main(["--root", str(root)]) == 1   # 扫描面收缩必须显式改闸,不许静默


def test_new_legs_zh_tail_var_red(tmp_path):
    """评审 P2-1 增补腿:zh 尾句 7 🔑、五个变量(数词)。同一批的 mermaid 7 keyed 腿
    2026-12-08(#972)随图换成静态 SVG,改指 assets/diagrams/,见
    test_readme_pipeline_svg_counts_flipped_red。"""
    errs = _mutated_copy(tmp_path, "README.zh-CN.md", r"剩下 9 个 🔑 源",
                         "剩下 7 个 🔑 源")
    assert any("尾句" in e for e in errs), errs
    errs = _mutated_copy(tmp_path, "README.zh-CN.md", "六个变量", "五个变量")
    assert any("密钥变量数(数词" in e for e in errs), errs


@pytest.mark.parametrize("rel, fmt", [
    ("assets/diagrams/pipeline.svg", "{k0} keyless, {k1} keyed"),
    ("assets/diagrams/pipeline.zh-CN.svg", "{k0} 个免密钥，{k1} 个要密钥"),
])
def test_readme_pipeline_svg_counts_flipped_red(tmp_path, rel, fmt):
    """#972:README 管线图(静态 SVG,生成物)里的免钥数 / 带钥数真会咬。
    CI 判例:Mermaid 块换图后这两条腿在 README 里悬空,闸脚本本身照绿
    (失配退出比对),是 test_all_check_legs_active_on_real_docs 把它拦下的——
    所以腿改指图文件;两个捕获组各翻一次都要红,报错前缀是仓根相对路径。"""
    c = csc.derive_counts()
    old = fmt.format(k0=c["keyless_public"], k1=c["keyed"])
    assert old in (REPO / rel).read_text(encoding="utf-8"), (rel, old)
    errs = _mutated_copy(tmp_path, rel, re.escape(old),
                         fmt.format(k0=c["keyless_public"] - 1, k1=c["keyed"] + 1))
    assert len(errs) == 2, errs
    assert all(e.startswith(rel + ":") and "README 管线图" in e for e in errs), errs


def test_readme_zh_pipeline_alt_total_flipped_red(tmp_path):
    """#1075:README.zh-CN 管线图替代文字「公开情报源 N 个 →」(源在数字前,
    BROAD_ZH 通扫接不住),登记进 _CHECKS 后改坏必红,报错以行号前缀开头、
    带腿说明;夹具树整树跑 main 也退出 1。"""
    c = csc.derive_counts()
    old = f"公开情报源 {c['public_total']} 个 →"
    zh_readme = (REPO / "README.zh-CN.md").read_text(encoding="utf-8")
    assert old in zh_readme
    # 行号现算:夹具改的是真仓 README,master 一改行号就漂(2026-12-16 修批复审 P2)
    old_line = zh_readme[: zh_readme.index(old)].count("\n") + 1
    errs = _mutated_copy(tmp_path, "README.zh-CN.md", re.escape(old),
                         f"公开情报源 {c['public_total'] + 1} 个 →")
    assert any("管线图替代文字" in e for e in errs), errs
    assert any(e.startswith(f"README.zh-CN.md:{old_line}:") for e in errs), errs
    root = _fixture_root(tmp_path)
    p = root / "README.zh-CN.md"
    p.write_text(p.read_text(encoding="utf-8").replace(old, "公开情报源 1 个 →"),
                 encoding="utf-8")
    assert csc.main(["--root", str(root)]) == 1


def test_new_legs_manual_key_envs_word_red(tmp_path):
    """评审 P2-1 增补腿:MANUAL 双语 five source keys / 五个源密钥(数词)。"""
    errs = _mutated_copy(tmp_path, "doc/MANUAL.md", "the six source keys",
                         "the five source keys")
    assert any("密钥变量数(数词" in e for e in errs), errs
    errs = _mutated_copy(tmp_path, "doc/MANUAL.zh-CN.md", "六个源密钥", "五个源密钥")
    assert any("密钥变量数(数词" in e for e in errs), errs


def test_new_leg_glossary_registered_total_red(tmp_path):
    """评审 P2-2 增补腿:GLOSSARY 源底座条活计数(登记总数口径,含私有源)。"""
    c = csc.derive_counts()
    errs = _mutated_copy(tmp_path, "doc/GLOSSARY.md",
                         rf"全部 {len(c['registered'])} 个源",
                         f"全部 {len(c['registered']) - 1} 个源")
    assert any("登记源总数" in e for e in errs), errs


def test_all_check_legs_active_on_real_docs():
    """评审 P2:激活钉死——_CHECKS 每条 (文件, 正则) 必须在真文档至少命中一次。

    没有它,文档改写致某条正则悬空时闸面会静默缩水(宁少算=失配退出比对),
    test_real_docs_all_green 在「激活」与「悬空」两态下都绿,无法区分。"""
    for fname, pattern, _expects, _what in csc._CHECKS:
        real = REPO / fname
        if fname in csc.DOCS_REPO_FILES and not real.is_file():
            # 文档仓受管面(#2181):docs/ 是嵌套私有仓,CI 与工作树没有真档,
            # 激活钉跳过;主检出(真档在场)照钉,悬空在本机会红。
            continue
        text = real.read_text(encoding="utf-8")
        assert any(pattern.search(ln) for ln in text.splitlines()), (
            f"{fname} 的比对腿已悬空(正则 {pattern.pattern!r} 在真文档零命中)——"
            f"文档已改写,请更新该腿或其期望")


@pytest.mark.parametrize("rel", [
    "assets/social-preview.svg",
])
def test_subdir_doc_total_flipped_red(tmp_path, rel):
    """子目录文档的公开源总数腿真会咬(2026-11-25 #451 评审记录 4)。

    三个集成件 2026-12-25 删数字出列(卡 2 U1),参数表只剩 svg。

    这四条腿按仓根相对路径分派。首版 test_real_docs_all_green 没把 rel 传给
    check_doc,子目录腿被静默跳过而测试照绿——所以每条腿都要有一个「改坏
    必红」的夹具,报错前缀也必须是仓根相对路径(否则看不出是哪个目录的
    README)。句式从 _CHECKS 现取,源数漂移不炸夹具。"""
    c = csc.derive_counts()
    legs = [pat for fname, pat, _e, _w in csc._CHECKS if fname == rel]
    assert len(legs) == 1, (rel, legs)
    text = (REPO / rel).read_text(encoding="utf-8")
    m = next(leg.search(ln) for leg in legs for ln in text.splitlines()
             if leg.search(ln))
    old = m.group(0)
    new = old.replace(m.group(1), str(c["public_total"] + 1), 1)
    assert new != old
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text.replace(old, new, 1), encoding="utf-8")
    errs = csc.check_doc(p, c, rel)
    assert len(errs) == 1 and errs[0].startswith(rel + ":"), errs
    assert f"登记表派生 {c['public_total']},文档写 {c['public_total'] + 1}" in errs[0]


def test_integration_files_carry_no_source_number():
    """卡 2 U1(所有者 2026-12-25 裁决 Q6):三个集成件里的源数直接删数字,
    不做生成件,也不进 DOC_FILES。再有人把数字写回去 → 这里红;
    源数的机器读数只在 scripts/check_source_counts.py。"""
    pat = re.compile(
        r"\d+\s+(?:fused\s+)?public\s+(?:feeds|sources)|IPs:\s*\d+\s+fused")
    for rel in ("integrations/wazuh/README.md",
                "integrations/wazuh/custom-ipradar",
                "scripts/fail2ban/ipradar.conf"):
        text = (REPO / rel).read_text(encoding="utf-8")
        assert not pat.search(text), f"{rel} 又写回了源数(卡 2 U1)"


# ── 源表层(2026-11-26 收尾):两份手册附录的双语源表名单对登记表(2026-12-07 README 重构前在 README)──

def _fixture_source_row(root, rel, name):
    """夹具手册附录源表层里「| name |」那一行(聚合源行名后带 `*`)。只在源表层里找。"""
    p = root / rel
    lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
    heading = dict(csc.SOURCE_TABLE_SECTIONS)[rel]
    start = next(i for i, ln in enumerate(lines) if ln.strip() == heading)
    hit = [i for i, ln in enumerate(lines) if i > start
           and re.match(rf"\| {name}( `\*`)? \|", ln)]
    assert len(hit) == 1, (rel, name, hit)
    return p, lines, hit[0]


def test_manual_source_tables_match_registry_on_real_repo():
    """两份手册附录的源表名单 == 公开源集合(登记 − eval_excluded)。"""
    assert csc.check_source_tables(REPO, csc.derive_counts()) == []


def test_manual_source_table_row_dropped_red(tmp_path):
    """源表少一行(2026-11-25 量出的漏法:计数句全对、表里没补行)→ 红,报出缺的源名;main 也红。"""
    root = _fixture_root(tmp_path)
    p, lines, i = _fixture_source_row(root, "doc/MANUAL.md", "echelon")
    p.write_text("".join(lines[:i] + lines[i + 1:]), encoding="utf-8")
    errs = csc.check_source_tables(root, _fixture_counts(root))
    assert len(errs) == 1 and errs[0].startswith("doc/MANUAL.md:"), errs
    assert "缺 ['echelon']" in errs[0] and "多 无" in errs[0], errs
    assert csc.main(["--root", str(root)]) == 1


def test_manual_source_table_unknown_name_red(tmp_path):
    """源表多出一个登记表里没有的名字 → 红,「多」带行号(要去那一行改)。"""
    root = _fixture_root(tmp_path)
    p, lines, i = _fixture_source_row(root, "doc/MANUAL.zh-CN.md", "echelon")
    lines[i] = lines[i].replace("| echelon |", "| ghost_source |", 1)
    p.write_text("".join(lines), encoding="utf-8")
    errs = csc.check_source_tables(root, _fixture_counts(root))
    assert len(errs) == 1 and errs[0].startswith("doc/MANUAL.zh-CN.md:"), errs
    assert "缺 ['echelon']" in errs[0], errs
    assert f"多 ['ghost_source(第 {i + 1} 行)']" in errs[0], errs
    assert csc.main(["--root", str(root)]) == 1


def test_manual_source_table_private_source_listed_red(tmp_path):
    """eval_excluded 的私有源(honyport)写进公开源表 → 红:公开源 = 登记 − eval_excluded 的口径钉。"""
    root = _fixture_root(tmp_path)
    p, lines, i = _fixture_source_row(root, "doc/MANUAL.md", "nerd_medconf")
    lines.insert(i, "| honyport | local | private observation source | |\n")
    p.write_text("".join(lines), encoding="utf-8")
    errs = csc.check_source_tables(root, _fixture_counts(root))
    assert len(errs) == 1 and "多 ['honyport(第 " in errs[0] and "缺 无" in errs[0], errs


def test_manual_source_table_duplicate_row_red(tmp_path):
    """同一源在表里出现两次 → 红(加源流程重跑把行加两遍的形状)。"""
    root = _fixture_root(tmp_path)
    p, lines, i = _fixture_source_row(root, "doc/MANUAL.md", "nerd_medconf")
    lines.insert(i, lines[i])
    p.write_text("".join(lines), encoding="utf-8")
    errs = csc.check_source_tables(root, _fixture_counts(root))
    assert len(errs) == 1 and "重复出现的源 ['nerd_medconf']" in errs[0], errs


def test_manual_source_table_section_or_header_rewritten_fails_loud(tmp_path):
    """标题被改写、或节里混进一张非源表 → 这一层不静默退出:名单比对一退出,缺行就永远看不见。"""
    root = _fixture_root(tmp_path)
    p = root / "doc/MANUAL.md"
    text = p.read_text(encoding="utf-8")
    p.write_text(text.replace("## Appendix: Data sources and acknowledgements", "## Sources & Thanks"),
                 encoding="utf-8")
    errs = csc.check_source_tables(root, _fixture_counts(root))
    assert len(errs) == 1 and errs[0].startswith("doc/MANUAL.md:") and "找不到二级标题" in errs[0], errs
    assert csc.main(["--root", str(root)]) == 1
    # 附录节是手册最后一节:把一张非源表塞进节内(标题之后)
    p.write_text(text.replace(
        "## Appendix: Data sources and acknowledgements\n",
        "## Appendix: Data sources and acknowledgements\n\n"
        "| Key | Meaning |\n|---|---|\n| x | y |\n", 1),
        encoding="utf-8")
    errs = csc.check_source_tables(root, _fixture_counts(root))
    assert len(errs) == 1 and "表头不是「Source / 源」" in errs[0], errs
    p.write_text(text, encoding="utf-8")   # 还原:下一种情形从不带那张表的版本开始
    # 首格不是源名形状(带了说明文字)同样报错:名单比对不带着读不懂的行往下走
    p2, lines2, j = _fixture_source_row(root, "doc/MANUAL.md", "nerd_medconf")
    lines2[j] = lines2[j].replace("| nerd_medconf |", "| nerd_medconf (paid tier) |", 1)
    p2.write_text("".join(lines2), encoding="utf-8")
    errs = csc.check_source_tables(root, _fixture_counts(root))
    assert len(errs) == 1 and f"第 {j + 1} 行首格" in errs[0] and "不是源名形状" in errs[0], errs


def test_manual_source_table_empty_first_cell_red(tmp_path):
    """首格为空的表行不静默跳过:既不计也不报就等于放走一行(本层「不静默」的说法要成立)。"""
    root = _fixture_root(tmp_path)
    p, lines, i = _fixture_source_row(root, "doc/MANUAL.md", "nerd_medconf")
    lines[i] = lines[i].replace("| nerd_medconf |", "|  |", 1)
    p.write_text("".join(lines), encoding="utf-8")
    errs = csc.check_source_tables(root, _fixture_counts(root))
    assert len(errs) == 1 and f"第 {i + 1} 行首格「」不是源名形状" in errs[0], errs


def test_manual_source_table_scope_ends_at_next_h2(tmp_path):
    """下一个二级标题之后的表不归这一层管:在附录之后(夹具里补一个二级标题)放一张非源表,仍绿。
    (实现里收口的那个 break 删掉就红——真手册附录是最后一节、节后没有表行,别的测试钉不住它。)"""
    root = _fixture_root(tmp_path)
    p = root / "doc/MANUAL.md"
    text = p.read_text(encoding="utf-8")
    p.write_text(text + "\n## After the appendix\n\n| Key | Meaning |\n|---|---|\n| x | y |\n",
                 encoding="utf-8")
    assert csc.check_source_tables(root, _fixture_counts(root)) == []


def test_manual_source_table_ignores_fenced_block_and_reads_indented_rows(tmp_path):
    """节里的三反引号围栏内含表行 → 不算表;行首缩进两个空格的源表行 → 照收。"""
    root = _fixture_root(tmp_path)
    p = root / "doc/MANUAL.md"
    text = p.read_text(encoding="utf-8")
    p.write_text(text.replace(
        "### Geo & ASN",
        "```\n| Key | Meaning |\n|---|---|\n| x | y |\n```\n\n### Geo & ASN"),
        encoding="utf-8")
    assert csc.check_source_tables(root, _fixture_counts(root)) == []
    p, lines, i = _fixture_source_row(root, "doc/MANUAL.md", "nerd_medconf")
    lines[i] = "  " + lines[i]
    p.write_text("".join(lines), encoding="utf-8")
    assert csc.check_source_tables(root, _fixture_counts(root)) == []


def test_missing_readme_is_reported_not_raised(tmp_path, capsys):
    """手册缺失:本层报一条错、main 红——不让 FileNotFoundError 穿出去只剩 traceback。"""
    root = _fixture_root(tmp_path)
    (root / "doc/MANUAL.zh-CN.md").unlink()
    assert csc.main(["--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert "doc/MANUAL.zh-CN.md: 源表层退出比对失败" in out, out[-600:]


# ── --fix 改写模式(#1075 步骤 3)────────────────────────────────

def _read(root, rel):
    return (root / rel).read_text(encoding="utf-8")


def test_fix_word_number_write_back_stays_word(tmp_path, capsys):
    """① 数词腿改写写回同语言数词(eight,不是 8)。"""
    root = _fixture_root(tmp_path)
    p = root / "doc/MANUAL.md"
    p.write_text(_read(root, "doc/MANUAL.md").replace(
        "The nine keyed sources", "The eight keyed sources"), encoding="utf-8")
    rc = csc.main(["--fix", "--root", str(root)])
    assert rc == 0
    assert "The nine keyed sources" in _read(root, "doc/MANUAL.md")
    assert "The 9 keyed sources" not in _read(root, "doc/MANUAL.md")


def test_fix_name_list_leg_report_only(tmp_path, capsys):
    """② 名单腿不造假改写:行内带钥源名单缺名 → 文件原样、重检仍红、[人手] 前缀。"""
    root = _fixture_root(tmp_path)
    p = root / "README.zh-CN.md"
    before = _read(root, "README.zh-CN.md")
    p.write_text(before.replace(
        "ipinfo_lite / abuseipdb / otx / otx_subscribed /",
        "ipinfo_lite / abuseipdb / otx /"), encoding="utf-8")
    rc = csc.main(["--fix", "--root", str(root)])
    assert rc == 1
    assert _read(root, "README.zh-CN.md") == p.read_text(encoding="utf-8")
    out = capsys.readouterr().out
    assert "[人手]" in out and "行内带钥源名单" in out


def test_fix_scan_leg_only_hint_and_exit_1(tmp_path, capsys):
    """③ 通扫层命中(不在 _CHECKS 槽位)→ 文件不动、退出 1、带加腿指引。"""
    root = _fixture_root(tmp_path)
    new = root / "integrations/newtool/README.md"
    new.parent.mkdir(parents=True)
    new.write_text("ipradar ships 29 fused public feeds for your SIEM.\n",
                   encoding="utf-8")
    rc = csc.main(["--fix", "--root", str(root)])
    assert rc == 1
    assert new.read_text(encoding="utf-8").startswith(
        "ipradar ships 29 fused public feeds")
    out = capsys.readouterr().out
    assert "_CHECKS" in out and "例外表" in out


def test_fix_only_digit_chars_differ(tmp_path):
    """④ 改写只动数字:改后文件去掉数字字符与真仓原文逐字符相等。"""
    import re as _re
    root = _fixture_root(tmp_path)
    # 造坏:README.md 总数 +1、MANUAL.zh-CN 分数 −1
    c = _fixture_counts(root)
    p = root / "README.md"
    p.write_text(_read(root, "README.md").replace(
        f"Pull {c['public_total']} public sources",
        f"Pull {c['public_total'] + 1} public sources"), encoding="utf-8")
    p2 = root / "doc/MANUAL.zh-CN.md"
    p2.write_text(_read(root, "doc/MANUAL.zh-CN.md").replace(
        f"（{c['public_total']} 个源中的 {c['keyless_public']} 个）",
        f"（{c['public_total']} 个源中的 {c['keyless_public'] - 1} 个）"),
        encoding="utf-8")
    assert csc.main(["--fix", "--root", str(root)]) == 0
    strip_digits = lambda s: _re.sub(r"[0-9]", "", s)
    assert strip_digits(_read(root, "README.md")) == strip_digits(
        (REPO / "README.md").read_text(encoding="utf-8"))
    assert strip_digits(_read(root, "doc/MANUAL.zh-CN.md")) == strip_digits(
        (REPO / "doc/MANUAL.zh-CN.md").read_text(encoding="utf-8"))


def test_fix_shrink_direction(tmp_path, capsys):
    """⑤ 删源方向:注销一个免钥公开源 → --fix 把文档数字改小。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    keyless = [n for n in c["public_names"] if n not in c["keyed_names"]]
    victim = keyless[0]
    # 找到承载该源的文件并整文件删除(用与 derive_counts 同一条 ast 判定定位;
    # 字符串搜索会漏引号形态不同的模块)
    import ast as _ast
    src_dir = root / "backend/ipdb/_sources"
    holder = [f for f in sorted(src_dir.glob("*.py"))
              if not f.stem.startswith("_")
              and any(victim in (csc._assigned_attrs(n).get("name"),)
                      for n in _ast.parse(f.read_text(encoding="utf-8")).body
                      if isinstance(n, _ast.ClassDef))]
    assert len(holder) == 1, (victim, holder)
    holder[0].unlink()
    new_total = c["public_total"] - 1
    # 数字腿照改;但源表名单行(anycast_census)机器只核不改 → 人手留红,退出 1
    rc = csc.main(["--fix", "--root", str(root)])
    assert rc == 1
    assert f"Pull {new_total} public sources" in _read(root, "README.md")
    assert f"公开情报源 {new_total} 个 →" in _read(root, "README.zh-CN.md")
    # 生成物 SVG 只核不改(#1075 修批 P2-1):旧数留在文件里,人手清单报不一致,改数走重出
    assert f"{c['keyless_public']} keyless, {c['keyed']} keyed" in _read(
        root, "assets/diagrams/pipeline.svg")
    out = capsys.readouterr().out
    assert "[人手]" in out and "源表名单与登记表不符" in out
    assert "assets/diagrams/pipeline.svg" in out and f"文档写 {c['keyless_public']}" in out


def test_fix_stale_total_regression(tmp_path):
    """⑥ 步骤 1 判例回归:文档写 76、登记表派生 77 → --fix 改回 77。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    stale = c["public_total"] - 1
    p = root / "README.zh-CN.md"
    p.write_text(_read(root, "README.zh-CN.md").replace(
        f"公开情报源 {c['public_total']} 个 →", f"公开情报源 {stale} 个 →"),
        encoding="utf-8")
    assert csc.main(["--root", str(root)]) == 1
    assert csc.main(["--fix", "--root", str(root)]) == 0
    assert f"公开情报源 {c['public_total']} 个 →" in _read(root, "README.zh-CN.md")


def test_fix_alt_paren_public_count_leg(tmp_path, capsys):
    """⑦ 截图 alt 括号内的公开源数也是登记槽位(#1075 修批 P1-1:旧 bumpManualImageAlt
    覆盖面,退役后两腿只钉外层数会漏——「77 public +」通扫不命中,闸绿但数已错)。
    两腿吃两个数字(registered, public_total):括号里的数改错,报告模式红、--fix 改回。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    reg = len(c["registered"])
    stale = c["public_total"] - 1
    where = {}
    for rel, old, new in (
        ("doc/MANUAL.md",
         f"tab: {reg} sources ({c['public_total']} public +",
         f"tab: {reg} sources ({stale} public +"),
        ("doc/MANUAL.zh-CN.md",
         f"tab:{reg} 源（{c['public_total']} 公开 +",
         f"tab:{reg} 源（{stale} 公开 +"),
    ):
        p = root / rel
        text = _read(root, rel)
        assert old in text, (rel, old)
        # 行号按夹具现算:夹具复制的是真仓文档,master 一改手册行号就漂
        # (2026-12-16 CI 红:写死 180,master 的 2cf55b4f 加了一行后实际 181)
        where[rel] = text[: text.index(old)].count("\n") + 1
        p.write_text(text.replace(old, new), encoding="utf-8")
    # 报告模式红:两条 alt 腿各报一条(改前红)
    assert csc.main(["--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert f"doc/MANUAL.md:{where['doc/MANUAL.md']}" in out and f"文档写 {stale}" in out
    assert f"doc/MANUAL.zh-CN.md:{where['doc/MANUAL.zh-CN.md']}" in out
    # --fix 改回,复检绿(改后)
    assert csc.main(["--fix", "--root", str(root)]) == 0
    assert f"tab: {reg} sources ({c['public_total']} public +" in _read(root, "doc/MANUAL.md")
    assert f"tab:{reg} 源（{c['public_total']} 公开 +" in _read(root, "doc/MANUAL.zh-CN.md")


def test_json_fix_mutex(tmp_path, capsys):
    """--json 与 --fix 同时给 = 语义不明(#1075 修批 P2-7:旧实现静默 --json 赢,
    调用方以为改了文件其实只出了数)。互斥报错,退出 2,不碰任何文件。"""
    root = _fixture_root(tmp_path)
    assert csc.main(["--json", "--fix", "--root", str(root)]) == 2
    err = capsys.readouterr().err
    assert "--json 与 --fix 互斥" in err


def test_fix_readme_alt_prose_leg(tmp_path, capsys):
    """README 两张管线图的 alt 行文也是登记槽位(#1075 修批2:旧实现不碰这两句,
    加源轮第一次 --fix 必红人手清单;入槽后 --fix 一次跑绿)。改错报告模式红、--fix 改回。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    stale = c["public_total"] - 1
    cur = c["public_total"]   # #1208:夹具是真仓副本,数字跟登记表派生,不写死(写死 77 让加源 PR 必红)
    for rel, old, new in (
        ("README.md", f"ingest: {cur} public sources", f"ingest: {stale} public sources"),
        ("README.zh-CN.md", f"公开情报源 {cur} 个 →", f"公开情报源 {stale} 个 →"),
    ):
        p = root / rel
        text = _read(root, rel)
        assert old in text, (rel, old)
        p.write_text(text.replace(old, new), encoding="utf-8")
    # 报告模式红:两条 alt 腿各报一条(改前红)
    assert csc.main(["--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert "README.md" in out and f"文档写 {stale}" in out
    assert "README.zh-CN.md" in out
    # --fix 改回,复检绿(改后)
    assert csc.main(["--fix", "--root", str(root)]) == 0
    assert f"ingest: {cur} public sources" in _read(root, "README.md")
    assert f"公开情报源 {cur} 个 →" in _read(root, "README.zh-CN.md")


def test_fix_preserves_crlf(tmp_path):
    """CRLF 文档 --fix 改一处数字后,其余行的 \\r\\n 都还在(#1075 修批2:read_text
    默认 universal newlines 会先把 \\r\\n 翻成 \\n,写回整份变 LF)。"""
    root = _fixture_root(tmp_path)
    cur = _fixture_counts(root)["public_total"]   # #1208:同上,不写死 77
    rel = "README.md"
    raw = _read(root, rel).replace("\n", "\r\n")
    (root / rel).write_bytes(raw.encode("utf-8"))
    # 改错一个数字(槽位腿),--fix 改回;前后整份保持 CRLF
    stale = raw.replace(f"keeps its {cur} sources alive",
                        f"keeps its {cur - 1} sources alive")
    assert stale != raw
    (root / rel).write_bytes(stale.encode("utf-8"))
    assert csc.main(["--fix", "--root", str(root)]) == 0
    out = (root / rel).read_bytes().decode("utf-8")
    assert f"keeps its {cur} sources alive" in out
    assert out.count("\r\n") == raw.count("\r\n")   # 行数不变,CRLF 全数保留
    assert "\n" not in out.replace("\r\n", "")      # 没有裸 LF


# ── 声明文件腿(#1796):sources.d/*.yaml 并入登记口径与 --fix 补行 ──

_DECL_GOOD = """name: decl_one
description: Declared test source
url: https://example.com/decl.txt
category: threat
parser: ip_list
attribution:
  name: Example Org
  url: https://example.com
"""


def _with_declaration(tmp_path, text=_DECL_GOOD, name="decl_one"):
    src, tokens = _mini_tree(tmp_path, with_eval_excluded=False)
    d = tmp_path / "sources.d"
    d.mkdir(exist_ok=True)
    (d / f"{name}.yaml").write_text(
        text.replace("decl_one", name), encoding="utf-8")
    return src, tokens, d


def test_derive_counts_yaml_source_registered_and_public(tmp_path):
    src, tokens, d = _with_declaration(tmp_path)
    c = csc.derive_counts(src, tokens, d)
    assert "decl_one" in c["registered"]
    assert "decl_one" in c["public_names"]   # 声明没有 eval_excluded,恒公开
    # 声明原文不进 counts(评审 P2-3:--json 不多键);要看原文走 derive_declarations。
    assert "declarations" not in c
    # python_names 只收 Python 源(声明已在 registered 里,不能回灌自比)
    decls = csc.derive_declarations(d, set())
    assert decls["decl_one"]["url"] == "https://example.com/decl.txt"


def test_derive_counts_missing_decl_dir_empty(tmp_path):
    src, tokens = _mini_tree(tmp_path)
    c = csc.derive_counts(src, tokens, tmp_path / "no-such-dir")
    assert c["registered"] == ["alpha", "beta", "gamma"]


def test_derive_counts_dup_declaration_name_red(tmp_path):
    src, tokens, d = _with_declaration(tmp_path)
    (d / "two.yaml").write_text(_DECL_GOOD, encoding="utf-8")
    with pytest.raises(ValueError,
                       match=r"声明源名重复.*decl_one\.yaml 与 two\.yaml"):
        csc.derive_counts(src, tokens, d)   # 评审 P2-4:两边文件名都点名


def test_derive_counts_declaration_python_name_clash_red(tmp_path):
    src, tokens, d = _with_declaration(tmp_path, name="alpha")
    with pytest.raises(ValueError, match="声明与 Python 源重名"):
        csc.derive_counts(src, tokens, d)


def test_derive_counts_declaration_missing_name_red(tmp_path):
    src, tokens, d = _with_declaration(tmp_path, text="url: https://x\n")
    with pytest.raises(ValueError, match="缺 name"):
        csc.derive_counts(src, tokens, d)


def test_derive_counts_yaml_syntax_error_red(tmp_path):
    src, tokens, d = _with_declaration(
        tmp_path, text="name: [unclosed\n  bad: : :\n")
    with pytest.raises(ValueError, match="YAML 语法错误"):
        csc.derive_counts(src, tokens, d)


def _manual_fixture(tmp_path):
    """两份手册的最小副本:附录 + threat 节表(一行锚行),供 --fix 补行。"""
    root = tmp_path / "repo"
    root.mkdir()
    en = ("## Appendix: Data sources and acknowledgements\n\n"
          "### Threat Reputation\n\n| Source | Provider | Contributes | 🔑 |\n"
          "|---|---|---|---|\n| anchor_src | [A](https://a.example) | x | |\n")
    zh = ("## 附录:数据源清单与致谢\n\n"
          "### 威胁信誉\n\n| 源 | 提供方 | 贡献 | 🔑 |\n"
          "|---|---|---|---|\n| anchor_src | [A](https://a.example) | x | |\n")
    (root / "doc").mkdir()
    (root / "doc/MANUAL.md").write_text(en, encoding="utf-8")
    (root / "doc/MANUAL.zh-CN.md").write_text(zh, encoding="utf-8")
    return root, en, zh


def test_fix_declared_manual_rows_inserts_both_languages(tmp_path):
    root, en, zh = _manual_fixture(tmp_path)
    _src, _tok, d = _with_declaration(tmp_path)
    decls = csc.derive_declarations(d, set())
    fixed, manual = csc.fix_declared_manual_rows(root, decls)
    assert len(fixed) == 2 and manual == []
    en_text = (root / "doc/MANUAL.md").read_text(encoding="utf-8")
    zh_text = (root / "doc/MANUAL.zh-CN.md").read_text(encoding="utf-8")
    # 英文表用 description;中文表同一行(add-lift 同款:两表行同形)
    assert ("| decl_one | [Example Org](https://example.com) "
            "| Declared test source | |") in en_text
    assert ("| decl_one | [Example Org](https://example.com) "
            "| Declared test source | |") in zh_text


def test_fix_declared_manual_rows_parser_fallback_text(tmp_path):
    root, _en, _zh = _manual_fixture(tmp_path)
    d = tmp_path / "sources.d"
    d.mkdir()
    doc = _DECL_GOOD.replace("description: Declared test source\n", "") \
                   .replace("parser: ip_list", "parser: csv")
    (d / "decl_one.yaml").write_text(doc, encoding="utf-8")
    decls = csc.derive_declarations(d, set())
    csc.fix_declared_manual_rows(root, decls)
    assert "| decl_one | [Example Org](https://example.com) | CSV | |" in \
        (root / "doc/MANUAL.md").read_text(encoding="utf-8")
    assert "| decl_one | [Example Org](https://example.com) | CSV | |" in \
        (root / "doc/MANUAL.zh-CN.md").read_text(encoding="utf-8")


def test_fix_declared_manual_rows_parser_fallback_text_zh(tmp_path):
    """中文表的 ip_list 兜底是「纯 IP/CIDR 名单」,不是英文文案(评审 P1-1:
    兜底文案只钉英文的漏网,中文腿坏了这条会红)。"""
    root, _en, _zh = _manual_fixture(tmp_path)
    d = tmp_path / "sources.d"
    d.mkdir()
    (d / "decl_one.yaml").write_text(
        _DECL_GOOD.replace("description: Declared test source\n", ""),
        encoding="utf-8")
    decls = csc.derive_declarations(d, set())
    csc.fix_declared_manual_rows(root, decls)
    zh_text = (root / "doc/MANUAL.zh-CN.md").read_text(encoding="utf-8")
    assert "| decl_one | [Example Org](https://example.com) " \
        "| 纯 IP/CIDR 名单 | |" in zh_text
    assert "plain IP/CIDR list" not in zh_text   # 中文手册不写英文兜底
    en_text = (root / "doc/MANUAL.md").read_text(encoding="utf-8")
    assert "| decl_one | [Example Org](https://example.com) " \
        "| plain IP/CIDR list | |" in en_text


def test_fix_declared_manual_rows_bad_name_and_pipe_desc_manual(tmp_path):
    """评审 P2-5:源名不合形状不写行(报人手);description 带 | 转义不撑破表格列。"""
    root, _en, _zh = _manual_fixture(tmp_path)
    d = tmp_path / "sources.d"
    d.mkdir()
    (d / "bad_name.yaml").write_text(
        _DECL_GOOD.replace("decl_one", "Bad-Name"), encoding="utf-8")
    (d / "pipe_desc.yaml").write_text(
        _DECL_GOOD.replace("decl_one", "pipe_desc").replace(
            "Declared test source", "has | pipe"), encoding="utf-8")
    decls = csc.derive_declarations(d, set())
    fixed, manual = csc.fix_declared_manual_rows(root, decls)
    assert any("Bad-Name" in m and "源名不合形状" in m for m in manual)
    assert len(fixed) == 2   # pipe_desc 照常补行
    assert "| has \\| pipe |" in (root / "doc/MANUAL.md").read_text(encoding="utf-8")
    assert "| has \\| pipe |" in (root / "doc/MANUAL.zh-CN.md").read_text(encoding="utf-8")


def test_fix_declared_manual_rows_missing_section_reported_not_crash(tmp_path):
    """评审 P2-2 遗留(#1819):节缺席 → 两份手册都不写盘(fixed == []),两份
    文件名都进人手清单,不抛 traceback——英文表就绪也不单独落盘,免得两份半截。"""
    root, en, zh = _manual_fixture(tmp_path)
    zh_text = zh.replace("### 威胁信誉\n", "")   # 中文表缺 threat 节
    (root / "doc/MANUAL.zh-CN.md").write_text(zh_text, encoding="utf-8")
    _src, _tok, d = _with_declaration(tmp_path)
    decls = csc.derive_declarations(d, set())
    fixed, manual = csc.fix_declared_manual_rows(root, decls)
    assert fixed == []   # 任一边报错 → 两边都不写(#1819)
    assert any("doc/MANUAL.zh-CN.md" in m and "源表节缺席" in m for m in manual)
    assert any("doc/MANUAL.md" in m and "两份一起留人手" in m for m in manual)   # 另一份也进人手清单(#1819)
    # 英文表也没被写:查落盘的文件,不查夹具字符串(review-1819 P2-1)
    assert "| decl_one |" not in (root / "doc/MANUAL.md").read_text(encoding="utf-8")


def _decl_row_sanitize(name, desc, att_name="Example Org", att_url="https://example.com"):
    return csc._decl_manual_row(name, {
        "attribution": {"name": att_name, "url": att_url},
        "description": desc,
    }, "en")


def test_fix_declared_manual_rows_crlf_bytes_roundtrip(tmp_path):
    """#1819:补行腿 newline="" 读写——CRLF 手册补行后原有行的 \r\n 字节面
    原样保留,新行也按 CRLF 落;再跑一遍幂等,字节零改动。"""
    root, en, zh = _manual_fixture(tmp_path)
    orig: dict[str, bytes] = {}
    for rel in ("doc/MANUAL.md", "doc/MANUAL.zh-CN.md"):
        p = root / rel
        raw = p.read_text(encoding="utf-8").replace("\n", "\r\n").encode("utf-8")
        orig[rel] = raw
        p.write_bytes(raw)
    _src, _tok, d = _with_declaration(tmp_path)
    decls = csc.derive_declarations(d, set())
    fixed, _manual = csc.fix_declared_manual_rows(root, decls)
    assert len(fixed) == 2
    after_first: dict[str, bytes] = {}
    for rel in ("doc/MANUAL.md", "doc/MANUAL.zh-CN.md"):
        raw = (root / rel).read_bytes()
        after_first[rel] = raw
        assert orig[rel] in raw   # 原有 CRLF 字节原样保留
        assert b"| decl_one |" in raw
        assert raw.count(b"\r\n") == orig[rel].count(b"\r\n") + 1   # 新行也是 CRLF
    fixed2, _manual2 = csc.fix_declared_manual_rows(root, decls)
    assert fixed2 == []
    for rel in ("doc/MANUAL.md", "doc/MANUAL.zh-CN.md"):
        assert (root / rel).read_bytes() == after_first[rel]   # 幂等,字节零改动


def test_decl_manual_row_newline_flattened():
    """#1819:description 带换行(YAML | 块)压成空格,一行还是一行。"""
    row = _decl_row_sanitize("nl_one", "line1\nline2")
    assert "\n" not in row
    assert "| line1 line2 | |" in row


def test_decl_manual_row_no_lone_trailing_backslash():
    """#1819:转义后截断,行尾不留孤立反斜杠(截在 \| 中间的那半)。"""
    # 转义后 = 89 个 a + "\|" + "b" 共 92 个字符,截到 90 个字符时正好落在
    # 转义对的反斜杠上(88 个 a 时转义对完整保留,旧实现也绿——review-1819 P1 证伪过)
    desc = "a" * 89 + "|" + "b"
    row = _decl_row_sanitize("clip_one", desc)
    # 取格式列文本(不能直接 split("|"),转义过的 \| 也会被切开)
    fmt_text = row.rsplit(" | |", 1)[0].split(") | ", 1)[1]
    assert fmt_text == "a" * 89   # 截断落在转义对中间 → 去掉孤反斜杠,只剩 a
    assert not fmt_text.endswith("\\")


def test_decl_manual_row_attribution_and_url_escaped():
    """#1819:attribution.name / url 里的 | 与 ] 转义,不撑破表格列/链接。"""
    row = _decl_row_sanitize(
        "esc_one", "plain desc",
        att_name="Or[g]an|ization", att_url="https://e/x|y]z")
    assert "[Or[g\\]an\\|ization](https://e/x\\|y\\]z)" in row


def test_fix_declared_manual_rows_idempotent_and_other_manual(tmp_path):
    root, _en, _zh = _manual_fixture(tmp_path)
    d = tmp_path / "sources.d"
    d.mkdir()
    (d / "decl_one.yaml").write_text(_DECL_GOOD, encoding="utf-8")
    (d / "other_cat.yaml").write_text(
        _DECL_GOOD.replace("decl_one", "other_cat").replace(
            "category: threat", "category: other"), encoding="utf-8")
    decls = csc.derive_declarations(d, set())
    fixed, manual = csc.fix_declared_manual_rows(root, decls)
    assert len(fixed) == 2
    assert any("other_cat" in m and "没有对应小节" in m for m in manual)
    before = (root / "doc/MANUAL.md").read_text(encoding="utf-8")
    fixed2, _manual2 = csc.fix_declared_manual_rows(root, decls)
    assert fixed2 == []
    assert (root / "doc/MANUAL.md").read_text(encoding="utf-8") == before   # 幂等


def test_report_mode_declaration_missing_from_manual_red(tmp_path, capsys):
    """评审 P2-7(任务书 §3.1 报告模式):声明并入公开名集后,手册源表缺
    「decl_one」照红点名(走 check_source_tables 的缺行报错,不是新腿)。"""
    root = _fixture_root(tmp_path, with_declarations=False)
    d = root / "backend/ipdb/sources.d"
    d.mkdir()
    (d / "decl_one.yaml").write_text(_DECL_GOOD, encoding="utf-8")
    assert csc.main(["--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert "缺 ['decl_one']" in out, out[-800:]


def test_fix_full_chain_declaration_appended(tmp_path, capsys):
    """评审 P2-7(--fix 整链):声明源 → 补手册行 + 改数;生成物 SVG 不改写
    (fix_doc 对 assets/diagrams 只核不改),收尾复检因 SVG 旧数红退出 1、
    人手清单点名——补行、[人手] 汇总与收尾 _report 复检三步都被这条踩到。"""
    root = _fixture_root(tmp_path, with_declarations=False)
    d = root / "backend/ipdb/sources.d"
    d.mkdir()
    (d / "decl_one.yaml").write_text(_DECL_GOOD, encoding="utf-8")
    rc = csc.main(["--fix", "--root", str(root)])
    assert rc == 1   # SVG 生成物旧数不在改写面,复检红(真实加源流程要重出图)
    out = capsys.readouterr().out
    assert "补声明源行 decl_one" in out
    assert "[人手]" in out and "pipeline.svg" in out
    for rel in ("doc/MANUAL.md", "doc/MANUAL.zh-CN.md"):
        text = (root / rel).read_text(encoding="utf-8")
        assert "| decl_one | [Example Org](https://example.com) " \
            "| Declared test source | |" in text


def test_decl_manual_row_keyed_without_description_raises():
    """#1859 票 A:带键声明(key_types)无 description → 抛 ValueError,
    不许落到「纯 IP/CIDR 名单」兜底文案;有 description 用 description。"""
    base = {
        "parser": "ip_list",
        "key_types": ["domain"],
        "attribution": {"name": "Example Org", "url": "https://example.com"},
    }
    with pytest.raises(ValueError) as ei:
        csc._decl_manual_row("keyed_one", base, "zh")
    assert "留给人手" in str(ei.value)
    row = csc._decl_manual_row("keyed_two", {**base, "description": "带键名单"},
                               "zh")
    assert "带键名单" in row


def test_insert_source_row_tail_note_idempotent():
    """评审 review-1907 P2-9:手册行首格带 `` `*` `` 尾注时,同名判定按
    裸名比对(从第一个反引号起截断)——已有尾注行不重复插(幂等);
    无尾注时正常插到表尾。"""
    text = (
        "### Sources 源表\n"
        "| 源 | 署名 | 格式 | 键 |\n"
        "| --- | --- | --- | --- |\n"
        "| `old_src` `*` | [Org](https://example.com) | ip |  |\n"
        "| other_src | [Org2](https://example.com) | ip |  |\n"
    )
    row = "| old_src | [Org](https://example.com) | ip |  |"
    # 已有 `old_src` `*` 尾注行 → 幂等,原样返回,不插第二行
    assert csc.insert_source_row(text, "Sources 源表", row) == text
    # 新源无尾注 → 插到节内表尾
    row2 = "| new_src | [Org](https://example.com) | ip |  |"
    out = csc.insert_source_row(text, "Sources 源表", row2)
    assert out.count("new_src") == 1
    assert out.splitlines()[-1].startswith("| new_src")


# ── #2013:证据索引 / 基础设施过滤派生腿 ────────────────────────

def test_number_word_helpers_round_trip():
    """#2013 数词扩到 1–99:_num 解析与 _render_number 同形态写回。"""
    assert csc._num("twenty-two") == 22
    assert csc._num("eighteen") == 18
    assert csc._num("ninety-nine") == 99
    assert csc._num("十八") == 18
    assert csc._num("二十二") == 22
    assert csc._num("二十") == 20
    assert csc._num("十") == 10
    assert csc._render_number("eighteen", 19) == "nineteen"
    assert csc._render_number("twenty-two", 23) == "twenty-three"
    assert csc._render_number("十八", 19) == "十九"
    assert csc._render_number("二十二", 21) == "二十一"


def test_num_rejects_illegal_compound_tail():
    """review-2020 P2:复合尾数只认个位 1–9,ten~nineteen 不接 tens 后。"""
    assert csc._num("twenty-ten") is None
    assert csc._num("twenty-nineteen") is None
    assert csc._num("twenty-two") == 22
    assert csc._num("nineteen") == 19


def test_illegal_compound_word_reds_doc_gate(tmp_path):
    """review-2020 P2:手册里写「twenty-ten」对应闸要红(数词无法解析)。"""
    errs = _mutated_copy(tmp_path, "doc/MANUAL.md",
                         "dnsbunker_cti — twenty-three in total",
                         "dnsbunker_cti — twenty-ten in total")
    assert any("无法解析" in e for e in errs), errs


def test_report_green_line_marks_infra_leg_skipped(capsys):
    """review-2020 P2:GLOSSARY 四数腿跳过时 GREEN 行留痕,不只 stderr。"""
    counts = csc.derive_all(REPO)
    pub_total = csc.derive_cloud_publishers(REPO / "backend/ipdb/_sources")
    assert csc._report(REPO, counts, pub_total,
                       attrs=csc.derive_roster_attrs(REPO)) == 0
    assert "(GLOSSARY 四数腿跳过" not in capsys.readouterr().out
    assert csc._report(REPO, counts, pub_total,
                       attrs=csc.derive_roster_attrs(REPO),
                       infra_skipped=True) == 0
    out = capsys.readouterr().out
    assert "(GLOSSARY 四数腿跳过:声明总数 ≠ 登记源总数)" in out, out


def test_derive_evidence_index_real_tree():
    counts = csc.derive_all()
    ev = counts["evidence_index"]
    ip_rows = counts["evidence_index_ip_rows"]
    assert set(ev) <= set(counts["registered"])
    assert set(ip_rows) <= set(ev)
    assert counts["evidence_index_no_ip"] == len(ev) - len(ip_rows)
    assert ev == sorted(ev) and len(ev) == len(set(ev))


def test_augment_infra_sum_mismatch_degrades_not_dies():
    """声明总数 ≠ 登记源数(fixture 树局部 sources.d):augment 回 False、
    infra 四数缺席、证据索引照常;check_doc 对缺键腿整条跳过(契约本身由
    test_infra_noise_filter_contract 钉,真仓不一致时 GLOSSARY 腿本轮不核)。"""
    counts = {"registered": ["only_one"]}
    assert csc.augment_counts(REPO, counts) is False
    assert "infra_class_false" not in counts
    assert "evidence_index" in counts


def test_manual_evidence_index_en_word_flipped_red(tmp_path):
    errs = _mutated_copy(tmp_path, "doc/MANUAL.md",
                         r"The twenty-three sources with an evidence index",
                         "The twenty-two sources with an evidence index")
    assert any("带证据索引源数" in e for e in errs), errs


def test_manual_evidence_index_total_en_word_flipped_red(tmp_path):
    errs = _mutated_copy(tmp_path, "doc/MANUAL.md",
                         r"dnsbunker_cti — twenty-three in total",
                         "dnsbunker_cti — twenty-two in total")
    assert any("带行源总数" in e for e in errs), errs


def test_manual_evidence_index_zh_word_flipped_red(tmp_path):
    errs = _mutated_copy(tmp_path, "doc/MANUAL.zh-CN.md",
                         r"二十三个带证据索引的源", "二十二个带证据索引的源")
    assert any("带证据索引源数" in e for e in errs), errs


def test_manual_evidence_index_total_zh_word_flipped_red(tmp_path):
    errs = _mutated_copy(tmp_path, "doc/MANUAL.zh-CN.md",
                         r"dnsbunker_cti 二十三个", "dnsbunker_cti 二十二个")
    assert any("带行源总数" in e for e in errs), errs


def test_glossary_infra_class_counts_flipped_red(tmp_path):
    c = csc.derive_all()
    errs = _mutated_copy(
        tmp_path, "doc/GLOSSARY.md",
        rf"类体显式 False {c['infra_class_false']} / True {c['infra_class_true']}",
        f"类体显式 False {c['infra_class_false'] + 1} / True {c['infra_class_true']}")
    assert any("基础设施过滤类体" in e for e in errs), errs


def test_glossary_infra_decl_counts_flipped_red(tmp_path):
    c = csc.derive_all()
    errs = _mutated_copy(
        tmp_path, "doc/GLOSSARY.md",
        rf"声明 YAML 顶层 False {c['infra_decl_false']} / True {c['infra_decl_true']}",
        f"声明 YAML 顶层 False {c['infra_decl_false']} / True {c['infra_decl_true'] + 1}")
    assert any("基础设施过滤声明" in e for e in errs), errs


# ── 卡 2 U2a(#2029):钉面只读底座 derive_roster_attrs / read_pins ──

def test_roster_attrs_real_repo_matches_pins():
    """真仓:每个登记源恰有 category/reliability/infra_noise_filter 三个键,
    名单与 derive_counts 的 registered 一致;两张 metadata 快照逐名相同
    (可靠度按数值比);申报名单与派生集合一致(卡 2 U3)。全部登记源的
    三样字面量设计者量过都在类体/声明顶层写了。"""
    attrs = csc.derive_roster_attrs()
    registered = csc.derive_counts()["registered"]
    assert sorted(attrs) == registered
    for name, v in attrs.items():
        assert set(v) == {"category", "reliability", "infra_noise_filter"}, name
        assert isinstance(v["category"], str) and v["category"], name
        assert isinstance(v["reliability"], (int, float)) \
            and not isinstance(v["reliability"], bool), name
        assert isinstance(v["infra_noise_filter"], bool), name
    pins = csc.read_pins()
    assert set(pins["old_categories"]) == set(attrs)
    assert set(pins["old_reliability"]) == set(attrs)  # #2038 P3-3:防空字典空转
    for name, cat in pins["old_categories"].items():
        assert cat == attrs[name]["category"], name
    for name, rel in pins["old_reliability"].items():
        assert float(rel) == float(attrs[name]["reliability"]), name
    # 卡 2 U3:申报名单 = 开关字面量 True 的源
    assert set(pins["declarers"]) == {
        n for n, v in attrs.items() if v["infra_noise_filter"] is True}


def test_roster_attrs_missing_literal_is_none(tmp_path):
    """类体没写字面量、声明只写必填键 → 三个键老实记 None,不补缺省值
    (继承来的缺省静态读不到,设计 §3.3 的已知坑)。"""
    root = tmp_path / "repo"
    src = root / "backend/ipdb/_sources"
    src.mkdir(parents=True)
    (src / "_base.py").write_text("class Source:\n    pass\n")
    (src / "alpha.py").write_text(
        "class Alpha:\n    name = 'alpha'\n    fields = ('city',)\n")
    decl = root / "backend/ipdb/sources.d"
    decl.mkdir(parents=True)
    (decl / "beta.yaml").write_text("name: beta\ndescription: 只写必填键\n")
    attrs = csc.derive_roster_attrs(root)
    assert sorted(attrs) == ["alpha", "beta"]
    assert attrs["alpha"] == {"category": None, "reliability": None,
                              "infra_noise_filter": None}
    assert attrs["beta"] == {"category": None, "reliability": None,
                             "infra_noise_filter": None}


def test_roster_attrs_declaration_values(tmp_path):
    """声明 YAML 顶层三个键照读,类型不串:category 字符串、reliability
    float、infra_noise_filter bool。"""
    root = tmp_path / "repo"
    src = root / "backend/ipdb/_sources"
    src.mkdir(parents=True)
    (src / "_base.py").write_text("class Source:\n    pass\n")
    decl = root / "backend/ipdb/sources.d"
    decl.mkdir(parents=True)
    (decl / "beta.yaml").write_text(
        "name: beta\ncategory: asset\nreliability: 0.70\n"
        "infra_noise_filter: false\n")
    attrs = csc.derive_roster_attrs(root)
    v = attrs["beta"]
    assert v["category"] == "asset"
    assert v["reliability"] == 0.7 and isinstance(v["reliability"], float)
    assert v["infra_noise_filter"] is False


def test_read_pins_real_repo():
    """真仓:冒烟计数钉 = 登记总数;文件不缺、锚点全认得出;申报名单
    有序且与派生集合一致(卡 2 U3)。"""
    pins = csc.read_pins()
    assert pins["smoke_count"] == len(csc.derive_counts()["registered"])
    assert pins["missing_files"] == []
    assert pins["unparsed"] == []
    attrs = csc.derive_roster_attrs()
    assert pins["declarers"] == sorted(pins["declarers"])
    assert set(pins["declarers"]) == {
        n for n, v in attrs.items() if v["infra_noise_filter"] is True}


def test_read_pins_missing_files(tmp_path):
    """空树:三份钉文件全缺 → missing_files 点名三份,读数留空,不抛异常。"""
    pins = csc.read_pins(tmp_path)
    assert sorted(pins["missing_files"]) == sorted(csc.PIN_FILES)
    assert pins["smoke_count"] is None
    assert pins["old_categories"] == {}
    assert pins["old_reliability"] == {}
    assert pins["declarers"] == []
    assert pins["unparsed"] == []


def test_read_pins_unparsed_smoke(tmp_path):
    """冒烟计数锚点:断言符号改掉(0 处命中)与断言行复制成两行(2 处命中)
    都记进 unparsed 且 smoke_count 留空,不抛异常。"""
    root = tmp_path / "repo"
    rel = csc.PIN_FILES[0]
    dst = root / rel
    dst.parent.mkdir(parents=True, exist_ok=True)
    text = (Path(csc.REPO) / rel).read_text(encoding="utf-8")
    dst.write_text(text.replace("assert len(sources) ==",
                                "assert len(sources) >="), encoding="utf-8")
    pins = csc.read_pins(root)
    assert pins["smoke_count"] is None
    assert any(rel in u for u in pins["unparsed"]), pins["unparsed"]

    smoke_line = next(l for l in text.splitlines()
                      if "assert len(sources) ==" in l)
    dst.write_text(text + "\n" + smoke_line, encoding="utf-8")
    pins2 = csc.read_pins(root)
    assert pins2["smoke_count"] is None
    assert any(rel in u and "2 处" in u for u in pins2["unparsed"]), \
        pins2["unparsed"]


def test_read_pins_unparsed_snapshot(tmp_path):
    """快照锚点:`OLD_CATEGORIES = {` 改成带注解的赋值(顶层 ast.Assign
    认不出)→ old_categories 留空、unparsed 点名文件与变量;
    OLD_RELIABILITY 照常读出,不抛异常。"""
    root = tmp_path / "repo"
    rel = csc.PIN_FILES[1]
    dst = root / rel
    dst.parent.mkdir(parents=True, exist_ok=True)
    text = (Path(csc.REPO) / rel).read_text(encoding="utf-8")
    dst.write_text(text.replace("OLD_CATEGORIES = {",
                                "OLD_CATEGORIES: dict = {"), encoding="utf-8")
    pins = csc.read_pins(root)
    assert pins["old_categories"] == {}
    assert any(rel in u and "OLD_CATEGORIES" in u for u in pins["unparsed"]), \
        pins["unparsed"]
    assert pins["old_reliability"], "OLD_RELIABILITY 应照常读出"


def test_read_pins_bad_bytes_never_raises(tmp_path):
    """非 UTF-8 与含 NUL 的钉文件都不抛(#2038 P2-1):冒烟件记 unparsed 且
    smoke_count 留空,快照进 unparsed,不穿 traceback。"""
    root = tmp_path / "repo"
    smoke = root / csc.PIN_FILES[0]
    smoke.parent.mkdir(parents=True, exist_ok=True)
    smoke.write_bytes(b"# \xff\xfe\nassert len(sources) == 99\n")
    pins = csc.read_pins(root)
    assert pins["smoke_count"] is None
    assert any(csc.PIN_FILES[0] in u for u in pins["unparsed"]), pins["unparsed"]

    snap = root / csc.PIN_FILES[1]
    snap.parent.mkdir(parents=True, exist_ok=True)
    snap.write_bytes(b"OLD_CATEGORIES = {}\x00\n")
    pins2 = csc.read_pins(root)
    assert pins2["old_categories"] == {}
    assert any(csc.PIN_FILES[1] in u for u in pins2["unparsed"]), pins2["unparsed"]


def test_read_pins_snapshot_form_feed_line_split(tmp_path):
    """快照含 \x0c(换页符):按 \n 切行而不是 splitlines(),end_lineno 不错位,
    old_categories 照常读出(#2038 P3-1)。"""
    root = tmp_path / "repo"
    snap = root / csc.PIN_FILES[1]
    snap.parent.mkdir(parents=True, exist_ok=True)
    snap.write_text("# x\x0cy\nOLD_CATEGORIES = {\n    \"a\": \"b\",\n}\n",
                    encoding="utf-8")
    pins = csc.read_pins(root)
    assert pins["old_categories"] == {"a": "b"}
    assert all("OLD_CATEGORIES" not in u for u in pins["unparsed"]), \
        pins["unparsed"]  # OLD_RELIABILITY 本合成件没写,只看 categories 不错位


def test_read_pins_snapshot_unparsed_anchor_shapes(tmp_path):
    """快照三个认不出形状各一支(#2038 P3-2):语法错 / 收尾行不是单独一个 }
    / 值不是字面量 → 都进 unparsed、读数留空,不抛异常。"""
    root = tmp_path / "repo"
    snap = root / csc.PIN_FILES[1]
    snap.parent.mkdir(parents=True, exist_ok=True)
    text = (Path(csc.REPO) / csc.PIN_FILES[1]).read_text(encoding="utf-8")

    snap.write_text("OLD_CATEGORIES = {\n", encoding="utf-8")  # 语法错
    pins = csc.read_pins(root)
    assert pins["old_categories"] == {}
    assert any("语法错" in u for u in pins["unparsed"]), pins["unparsed"]

    # 收尾行不是单独一个 }:把 OLD_CATEGORIES 的收尾 } 挪到注释后面
    i = text.index("OLD_CATEGORIES = {")
    j = text.index("\n}", i)
    snap.write_text(text[:j] + "\n}  # 尾行注释" + text[j + 2:],
                    encoding="utf-8")
    pins = csc.read_pins(root)
    assert pins["old_categories"] == {}
    assert any("收尾行" in u for u in pins["unparsed"]), pins["unparsed"]

    snap.write_text(text.replace('    "ipinfo_lite": "geo_asn",',
                                 '    "ipinfo_lite": SOME_NAME,'),
                    encoding="utf-8")  # 值不是字面量:literal_eval 拒 Name 节点
    pins = csc.read_pins(root)
    assert pins["old_categories"] == {}
    assert any("值不是字面量" in u for u in pins["unparsed"]), pins["unparsed"]


def test_roster_attrs_bad_name_and_duplicate_raise(tmp_path):
    """坏名册 fail-loud 与 derive_counts 同口径(#2038 P3-5):非字面量 name
    与重名都 raise,不静默入册 / 覆盖。"""
    root = tmp_path / "repo"
    src = root / "backend/ipdb/_sources"
    src.mkdir(parents=True)
    (src / "_base.py").write_text("class Source:\n    pass\n")
    (src / "alpha.py").write_text(
        "class Alpha:\n    name = SOME_NAME\n    fields = ('city',)\n")
    with pytest.raises(ValueError, match="name 非字符串字面量"):
        csc.derive_roster_attrs(root)

    (src / "alpha.py").write_text(
        "class Alpha:\n    name = 'dup'\n    fields = ('city',)\n")
    (src / "beta.py").write_text(
        "class Beta:\n    name = 'dup'\n    fields = ('city',)\n")
    with pytest.raises(ValueError, match="源名重复注册"):
        csc.derive_roster_attrs(root)


# ── 卡 2 U2b(#2029):钉面比对 check_pins / 改写 fix_pins ──────────

_SMOKE_REL = csc.PIN_FILES[0]
_SNAP_REL = csc.PIN_FILES[1]


def _add_fake_source(root, *, reliability=True):
    """夹具树加一个声明齐全的假源(缺省带 reliability/infra_noise_filter
    字面量;reliability=False 时类体不写 reliability,造「钉面无法派生」)。"""
    lines = ['class ZzNewSrc:', '    name = "zz_new_src"',
             '    fields = ["ip"]', '    category = "threat"']
    if reliability:
        lines += ["    reliability = 0.9", "    infra_noise_filter = False"]
    (root / "backend/ipdb/_sources/zz_new_src.py").write_text(
        "\n".join(lines) + "\n", encoding="utf-8")


def _stale_pins(root):
    """只把钉改旧、登记表不动:冒烟钉 98→97(2026-12-28 撤源 #1802,
    真仓计数 99→98,本helper 同步下移一位),两张快照各删最后一行
    (threatdefence,含行尾注释)。"""
    p = root / _SMOKE_REL
    t = p.read_text(encoding="utf-8")
    p.write_text(t.replace("assert len(sources) == 98",
                           "assert len(sources) == 97"), encoding="utf-8")
    p = root / _SNAP_REL
    t = p.read_text(encoding="utf-8")
    t = re.sub(r'\n    "threatdefence": "[^"]*",[^\n]*', "", t, count=1)
    t = re.sub(r'\n    "threatdefence": [0-9.]+,[^\n]*', "", t, count=1)
    p.write_text(t, encoding="utf-8")


def _tree_bytes(root):
    return {str(p.relative_to(root)): p.read_bytes()
            for p in sorted(root.rglob("*")) if p.is_file()}


def test_pins_stale_red_three_sentences(tmp_path, capsys):
    """加源后钉没同步 → 默认门退 1,红句点名冒烟计数与两张快照缺行,
    并打一行 --fix 提示(只提示,不自动改)。"""
    root = _fixture_root(tmp_path)
    _add_fake_source(root)
    assert csc.main(["--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert f"发现冒烟计数钉 {_SMOKE_REL} 写 98,登记表派生 99" in out, out[-1500:]
    assert "metadata 快照 OLD_CATEGORIES 缺 1 行:zz_new_src" in out
    assert "metadata 快照 OLD_RELIABILITY 缺 1 行:zz_new_src" in out
    assert ("跑 python3 scripts/check_source_counts.py --fix 可补计数与成员行;"
            "值的变化、撤源行要手改") in out


def test_pins_fix_writes_count_and_rows_only(tmp_path, capsys):
    """--fix 补冒烟计数与快照缺行:计数只换数字(行尾注释逐字不动),快照
    插行带排序;除文档与两个钉文件外夹具树逐字节不变。收尾复检因示意图
    (生成物,--fix 不改)仍旧数退出 1,退出码不作断言。"""
    root = _fixture_root(tmp_path)
    _add_fake_source(root)
    smoke_before_line = next(l for l in (root / _SMOKE_REL)
                             .read_text(encoding="utf-8").splitlines()
                             if "assert len(sources) ==" in l)
    before = _tree_bytes(root)
    rc = csc.main(["--fix", "--root", str(root)])
    out = capsys.readouterr().out
    assert "FIX 发现冒烟计数钉 98→99(" in out, out[-2000:]
    assert "FIX metadata 快照 OLD_CATEGORIES 插入 zz_new_src(" in out
    assert "FIX metadata 快照 OLD_RELIABILITY 插入 zz_new_src(" in out
    smoke_after = (root / _SMOKE_REL).read_text(encoding="utf-8")
    assert "assert len(sources) == 99" in smoke_after
    after_line = next(l for l in smoke_after.splitlines()
                      if "assert len(sources) ==" in l)
    assert after_line.replace("99", "98") == smoke_before_line, "注释须逐字不动"
    snap = (root / _SNAP_REL).read_text(encoding="utf-8")
    assert '    "zz_new_src": "threat",\n' in snap
    assert '    "zz_new_src": 0.9,\n' in snap
    allowed = set(csc.DOC_FILES) | {_SMOKE_REL, _SNAP_REL}
    for rel, data in before.items():
        if rel in allowed:
            continue
        assert _tree_bytes(root)[rel] == data, rel


def test_pins_fix_idempotent(tmp_path, capsys):
    """只把钉改旧、登记表不动 → --fix 退 0;连跑第二次退 0 且无逐条 FIX
    改写行(汇总照常),两个钉文件逐字节相同。"""
    root = _fixture_root(tmp_path)
    _stale_pins(root)
    assert csc.main(["--fix", "--root", str(root)]) == 0
    capsys.readouterr()  # 第一轮的输出丢掉,只看第二轮(幂等:无逐条 FIX 行)
    pins1 = (root / _SMOKE_REL).read_bytes(), (root / _SNAP_REL).read_bytes()
    rc2 = csc.main(["--fix", "--root", str(root)])
    out = capsys.readouterr().out
    assert rc2 == 0
    assert "FIX — 改写 0 处" in out
    assert not re.search(r"\[source-counts\] FIX [^—]", out), out
    pins2 = (root / _SMOKE_REL).read_bytes(), (root / _SNAP_REL).read_bytes()
    assert pins2 == pins1


def test_pins_fix_ignores_comment_wording(tmp_path, capsys):
    """冒烟计数只认断言数字,注释写成什么都不影响比对与改写:注释原样
    留在行上,数字照常改回派生值。"""
    root = _fixture_root(tmp_path)
    _stale_pins(root)
    p = root / _SMOKE_REL
    t = p.read_text(encoding="utf-8")
    t = re.sub(r"assert len\(sources\) == 97.*",
               "assert len(sources) == 97          # 完全另写的一句注释",
               t, count=1)
    p.write_text(t, encoding="utf-8")
    assert csc.main(["--fix", "--root", str(root)]) == 0
    after = p.read_text(encoding="utf-8")
    assert "assert len(sources) == 98" in after
    assert "完全另写的一句注释" in after


def test_pins_anchor_broken_writes_nothing(tmp_path, capsys):
    """快照锚点认不出 → 一处都不写(冒烟计数也不写),红句原样进
    「钉面无法改写」;metadata 文件逐字节等于跑之前。"""
    root = _fixture_root(tmp_path)
    _stale_pins(root)
    p = root / _SNAP_REL
    p.write_text(p.read_text(encoding="utf-8").replace(
        "OLD_CATEGORIES = {", "OLD_CATEGORIES: dict = {"), encoding="utf-8")
    snap_before = p.read_bytes()
    assert csc.main(["--fix", "--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert "钉面认不出:" in out
    assert "钉面无法改写,钉文件一处没写:钉面认不出:" in out
    assert "assert len(sources) == 97" in (root / _SMOKE_REL).read_text(encoding="utf-8")
    smoke = (root / _SMOKE_REL).read_text(encoding="utf-8")
    assert "assert len(sources) == 97" in smoke, "冒烟计数也不许写"
    assert p.read_bytes() == snap_before


def test_pins_missing_file_red(tmp_path, capsys):
    """钉文件缺失:默认门红点名路径;--fix 不新建,退 1。"""
    root = _fixture_root(tmp_path)
    (root / _SMOKE_REL).unlink()
    assert csc.main(["--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert f"钉面文件缺失:{_SMOKE_REL}(比对面收缩须同步改本闸)" in out, out[-1500:]
    assert csc.main(["--fix", "--root", str(root)]) == 1
    assert not (root / _SMOKE_REL).exists(), "--fix 不许新建缺失的钉文件"


def test_pins_underivable_row_not_written(tmp_path, capsys):
    """reliability 字面量读不到 → 那张快照那一行不写、红句进人手;另一张
    快照与冒烟计数照写。"""
    root = _fixture_root(tmp_path)
    _add_fake_source(root, reliability=False)
    csc.main(["--fix", "--root", str(root)])
    out = capsys.readouterr().out
    assert ("钉面无法派生:zz_new_src 的 reliability 不是类体或声明顶层的"
            "字面量") in out, out[-2000:]
    assert "assert len(sources) == 99" in (root / _SMOKE_REL).read_text(encoding="utf-8")
    snap = (root / _SNAP_REL).read_text(encoding="utf-8")
    assert '    "zz_new_src": "threat",\n' in snap
    assert '"zz_new_src": 0.9' not in snap


def test_pins_value_and_extra_rows_manual_only(tmp_path, capsys):
    """值不同与多出来的行:--fix 只补计数,两处原样不动,红句以
    [人手] 开头并算进汇总的人手待办数(Q23/Q24:登记表读不到的时候
    自动删会把整份快照清空)。"""
    root = _fixture_root(tmp_path)
    _stale_pins(root)
    p = root / _SNAP_REL
    t = p.read_text(encoding="utf-8")
    t = t.replace('"ipinfo_lite": 0.95', '"ipinfo_lite": 0.5')
    t = t.replace("OLD_CATEGORIES = {\n",
                  'OLD_CATEGORIES = {\n    "ghost_src": "threat",\n', 1)
    p.write_text(t, encoding="utf-8")
    assert csc.main(["--fix", "--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert "[source-counts] [人手] metadata 快照 OLD_RELIABILITY 值不同:ipinfo_lite" in out
    assert "[source-counts] [人手] metadata 快照 OLD_CATEGORIES 多 1 行:ghost_src" in out
    after = p.read_text(encoding="utf-8")
    assert '"ipinfo_lite": 0.5' in after, "值的变化不许机器改回"
    assert '    "ghost_src": "threat",\n' in after, "撤源行不许机器删"
    smoke = (root / _SMOKE_REL).read_text(encoding="utf-8")
    assert "assert len(sources) == 98" in smoke, "计数照补"
    m = re.search(r"FIX — 改写 \d+ 处;人手待办 (\d+) 处", out)
    manual_n = len(re.findall(r"^\[source-counts\] \[人手\] ", out, re.M))
    assert m and int(m.group(1)) == manual_n, (m.group(1) if m else None, manual_n)


def test_report_green_line_counts_pins(capsys):
    """绿行的「钉 N 份」按这一轮真比过的钉文件数现算(卡 2 U3 起申报名单
    并进比对,3 份)。"""
    assert csc.main([]) == 0
    out = capsys.readouterr().out
    assert "、钉 3 份" in out, out
    assert "钉 2 份" not in out


# ── 卡 2 U3:infra_noise_filter 申报名单 ───────────────────────

_DECL_REL = csc.PIN_FILES[2]
_FIX_INSERT_TAIL = ("   # 待补评审票号(由 scripts/check_source_counts.py "
                    "--fix 插入;写上日期和一句为什么开)")


def _fake_noise_source(root, *, noise=True):
    """U3 用的假源(与 _add_fake_source 同形,开关可指定):noise=True
    时类体写 infra_noise_filter = True。"""
    lines = ['class ZzNewSrc:', '    name = "zz_new_src"',
             '    fields = ["ip"]', '    category = "threat"',
             '    reliability = 0.9']
    if noise:
        lines.append("    infra_noise_filter = True")
    (root / "backend/ipdb/_sources/zz_new_src.py").write_text(
        "\n".join(lines) + "\n", encoding="utf-8")


def _delete_two_roster_names(text):
    """把 phishing_database 与 tweetfeed 从申报名单集合里撤掉(造「缺 2 名」;
    只碰集合行,docstring 里的斜杠连写不匹配。myip_ms 原在本测试的删名对,
    2026-12-28 随撤源 #1802 换成 phishing_database——名单以真文件
    tests/sources/test_infra_noise_filter.py 的现行为准)。"""
    text = text.replace('"phishing_database", "cps_collected_iocs"',
                        '"cps_collected_iocs"')
    return text.replace('"tweetfeed", "dataplane"', '"dataplane"')


def test_declarers_stale_red_fix_inserts_name(tmp_path, capsys):
    """开关 True 的源登记表有、名单没有 → 默认门红出申报名单缺名句;
    --fix 插在最后一个实体行(codelake_hashes)之后、收尾出列注释之前
    (代裁 C8),插行票号写「待补」并进人手清单。撤掉 check_pins 的申报名单
    缺名红句或 fix_pins 的 _insert_declarers_rows 调用,本条红。"""
    root = _fixture_root(tmp_path)
    _fake_noise_source(root)
    assert csc.main(["--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert (f"infra_noise_filter 申报名单 {_DECL_REL} "
            f"缺 1 名:zz_new_src") in out, out[-2000:]
    capsys.readouterr()
    assert csc.main(["--fix", "--root", str(root)]) == 1  # eval 例外预填,照旧红
    out = capsys.readouterr().out
    assert "FIX infra_noise_filter 申报名单 插入 zz_new_src(" in out, out[-2000:]
    assert ("[人手] infra_noise_filter 申报名单新增 "
            "zz_new_src:行尾评审票号待补") in out
    after = (root / _DECL_REL).read_text(encoding="utf-8")
    inserted = f'        "zz_new_src",{_FIX_INSERT_TAIL}\n'
    assert after.count(inserted) == 1
    codelake_line = next(l for l in after.split("\n")
                         if l.startswith('        "codelake_hashes"'))
    assert inserted in after.split(codelake_line, 1)[1], "插在 codelake_hashes 行之后"
    assert "# phishdestroy 出列" in after.split(inserted, 1)[1], "插在出列注释之前"
    assert "assert len(sources) == 99" in (root / _SMOKE_REL).read_text(encoding="utf-8")
    assert '    "zz_new_src": "threat",\n' in (root / _SNAP_REL).read_text(encoding="utf-8")


def test_declarers_false_source_not_inserted(tmp_path, capsys):
    """开关 False 的源不进名单:登记多了它,默认门申报名单一句不出,
    --fix 也不碰名单文件(字节级不变)。撤掉派生集合里的 is True 过滤,
    本条红。"""
    root = _fixture_root(tmp_path)
    _add_fake_source(root)   # infra_noise_filter = False
    before = (root / _DECL_REL).read_bytes()
    assert csc.main(["--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert "申报名单" not in out, out[-2000:]
    assert csc.main(["--fix", "--root", str(root)]) == 1
    capsys.readouterr()
    assert (root / _DECL_REL).read_bytes() == before


def test_declarers_extra_name_manual_only(tmp_path, capsys):
    """名单多出来的名字(撤源后的幽灵行):--fix 只报不改,行原样留着
    (裁决 Q24)。删掉 extra_names 只进人手清单的分支,本条红。"""
    root = _fixture_root(tmp_path)
    p = root / _DECL_REL
    t = p.read_text(encoding="utf-8")
    t = t.replace("    assert got == {\n",
                  '    assert got == {\n        "ghost_src",   # test\n', 1)
    p.write_text(t, encoding="utf-8")
    before = p.read_bytes()
    assert csc.main(["--fix", "--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert (f"[source-counts] [人手] infra_noise_filter 申报名单 {_DECL_REL} "
            f"多 1 名:ghost_src") in out, out[-2000:]
    assert "撤源、关开关后手改" in out
    assert p.read_bytes() == before


def test_declarers_fix_two_names_sorted_byte_exact(tmp_path, capsys):
    """缺两名(调用点 fix_pins 已按名排序)一次落盘,与手工构造的目标逐字节
    一致;再跑一遍零改动(幂等)。撤掉 fix_pins 里的 `sorted(want - have)`,
    本条红(顺序乱)。"""
    root = _fixture_root(tmp_path)
    p = root / _DECL_REL
    original = p.read_text(encoding="utf-8")
    codelake_line = next(l for l in original.split("\n")
                         if l.startswith('        "codelake_hashes"'))
    head, _, tail = original.partition(codelake_line)
    head = _delete_two_roster_names(head)
    p.write_text(head + codelake_line + tail, encoding="utf-8")
    assert csc.main(["--fix", "--root", str(root)]) == 0
    out = capsys.readouterr().out
    for n in ("phishing_database", "tweetfeed"):
        assert f"FIX infra_noise_filter 申报名单 插入 {n}(" in out
        assert f"申报名单新增 {n}:行尾评审票号待补" in out
    inserted = "".join(
        f'        "{n}",{_FIX_INSERT_TAIL}\n' for n in ("phishing_database", "tweetfeed"))
    assert tail.startswith("\n")
    assert p.read_text(encoding="utf-8") == (
        head + codelake_line + "\n" + inserted + tail[1:])
    capsys.readouterr()
    before = p.read_bytes()
    assert csc.main(["--fix", "--root", str(root)]) == 0
    out2 = capsys.readouterr().out
    assert p.read_bytes() == before
    assert "申报名单 插入" not in out2, "第二遍零改动"


def test_declarers_yaml_source_inserted(tmp_path, capsys):
    """sources.d 声明的开关 True 源同样进派生集合:--fix 把声明源
    decl_one 插进名单、插在最后一个实体行之后。声明腿真仓源不在
    (with_declarations=False),派生 None 的一堆红句照出,退出码不断言。"""
    root = _fixture_root(tmp_path, with_declarations=False)
    decl_dir = root / "backend/ipdb/sources.d"
    decl_dir.mkdir(parents=True)
    (decl_dir / "zz_decl_src.yaml").write_text(
        _DECL_GOOD + "reliability: 0.5\ninfra_noise_filter: true\n",
        encoding="utf-8")
    assert csc.main(["--fix", "--root", str(root)]) == 1  # eval 例外预填
    out = capsys.readouterr().out
    assert "FIX infra_noise_filter 申报名单 插入 decl_one" in out, out[-2000:]
    after = (root / _DECL_REL).read_text(encoding="utf-8")
    inserted = f'        "decl_one",{_FIX_INSERT_TAIL}\n'
    assert after.count(inserted) == 1
    codelake_line = next(l for l in after.split("\n")
                         if l.startswith('        "codelake_hashes"'))
    assert after.split(codelake_line, 1)[1].startswith("\n" + inserted)


def test_declarers_anchor_broken_writes_nothing(tmp_path, capsys):
    """名单锚点坏(断言改 !=,认出 0 处)+ 集合缺名 → 同快照的 blocked
    口径:钉面无法改写、一处不写、名单文件字节不变、退 1。删掉 fix_pins
    开头的锚点早退,本条红(会把名单当空集重写)。"""
    root = _fixture_root(tmp_path)
    _stale_pins(root)
    p = root / _DECL_REL
    t = _delete_two_roster_names(p.read_text(encoding="utf-8"))
    t = t.replace("assert got == {", "assert got != {")
    p.write_text(t, encoding="utf-8")
    before = p.read_bytes()
    assert csc.main(["--fix", "--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert f"{_DECL_REL} 的 infra_noise_filter 申报名单(断言认出 0 处,需恰 1 处)" in out
    assert "钉面认不出" in out and "钉面无法改写" in out and "一处没写" in out
    assert p.read_bytes() == before


def test_read_pins_unparsed_declarer_shapes(tmp_path):
    """认不出的五种形状各自记 unparsed、名单留空,不抛异常:断言右边不是
    集合字面量、恰两个同形断言、集合里有非字符串元素、收尾 } 与末名同行、
    文件语法错。撤掉 _read_declarers_pin 任一道形状检查,对应小节红。"""
    variants = {
        "not_set": 'got = {"a"}\nassert got == set(["a"])\n',
        "two_asserts": ('got = {"a"}\nassert got == {"a"}\n'
                        'assert got == {"a"}\n'),
        "int_element": 'got = {"a"}\nassert got == {"a", 1}\n',
        "brace_same_line": 'got = {"a"}\nassert got == {\n    "a"}\n',
        "syntax_error": "def f(:\n    pass\n",
    }
    for tag, body in variants.items():
        root = tmp_path / tag
        src = root / _DECL_REL
        src.parent.mkdir(parents=True)
        src.write_text(body, encoding="utf-8")
        pins = csc.read_pins(root)
        assert pins["declarers"] == [], (tag, pins)
        hits = [u for u in pins["unparsed"]
                if "infra_noise_filter 申报名单" in u]
        assert len(hits) == 1, (tag, pins["unparsed"])
        assert hits[0].startswith(_DECL_REL), (tag, hits)


# ── #2181 堆二(#2150):CODEMAP 写面 / 前端夹具第四形状 / SVG 重出 ──────────

def _copy_codemap(root, counts):
    """合成 CODEMAP(只含两条腿的锚句):docs/ 是嵌套私有仓,CI 与工作树没有
    真档,夹具不能拷真文件;锚句形状照 docs/CODEMAP.md「一句话架构」头句。"""
    dst = root / "docs/CODEMAP.md"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(
        "## 一句话架构\n\n"
        f"Python FastAPI 后端聚合 **99 个公开情报源**(免钥 80 / 带钥 7;"
        f"历史沿革从略),密钥变量 5;其余从略。\n", encoding="utf-8")
    return dst


def _copy_frontend_fixture(root):
    dst = root / csc.FRONTEND_FIXTURE_REL
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(REPO / csc.FRONTEND_FIXTURE_REL, dst)
    return dst


def test_fix_rewrites_codemap_head_numbers(tmp_path, capsys):
    """#20:CODEMAP 头句数字旧 → --fix 换现值(头数 = public_total)、rc 0。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    p = _copy_codemap(root, c)
    rc = csc.main(["--fix", "--root", str(root)])
    assert rc == 0
    after = p.read_text(encoding="utf-8")
    assert (f"聚合 **{c['public_total']} 个公开情报源**"
            f"(免钥 {c['keyless_public']} / 带钥 {c['keyed']}") in after
    assert f"密钥变量 {len(c['key_envs'])}" in after
    assert "99 个公开情报源" not in after


def test_codemap_missing_red_only_when_docs_is_repo(tmp_path, capsys):
    """#20:docs/CODEMAP.md 缺档——docs/.git 在场才红(与通扫白名单同口径);
    无 docs 目录的夹具树(即 CI)不红。"""
    root = _fixture_root(tmp_path)
    assert csc.main(["--root", str(root)]) == 0
    (root / "docs" / ".git").mkdir(parents=True)
    rc = csc.main(["--root", str(root)])
    assert rc == 1
    assert "docs/CODEMAP.md: 白名单文件缺失" in capsys.readouterr().out


def test_fix_frontend_fixture_updates_mock_assert_setlist(tmp_path, capsys):
    """#21:夹具数字旧(mock+断言+注释清单)→ --fix 三处换 keyless_public 现值。"""
    root = _fixture_root(tmp_path)
    p = _copy_frontend_fixture(root)
    c = _fixture_counts(root)
    before = p.read_text(encoding="utf-8")
    stale = before.replace(
        f"rebuild_pending_count: {c['keyless_public']},",
        "rebuild_pending_count: 80,").replace(
        f"/{c['keyless_public']} 个源等待重建/", "/80 个源等待重建/")
    assert stale != before
    p.write_text(stale, encoding="utf-8")
    rc = csc.main(["--fix", "--root", str(root)])
    assert rc == 0
    after = p.read_text(encoding="utf-8")
    assert f"rebuild_pending_count: {c['keyless_public']}," in after
    assert f"/{c['keyless_public']} 个源等待重建/" in after
    assert "rebuild_pending_count: 80," not in after
    derived = sorted({c["public_total"], len(c["registered"]), c["keyed"],
                      c["keyless_public"], len(c["key_envs"])})
    want = "派生集成员 [" + ", ".join(str(n) for n in derived) + "]"
    assert want in after
    assert "FIX" in capsys.readouterr().out


def test_fix_frontend_fixture_ambiguous_anchor_manual(tmp_path, capsys):
    """#21:断言锚多处 → 夹具一处不写、[人手] 行、文件原样。"""
    root = _fixture_root(tmp_path)
    p = _copy_frontend_fixture(root)
    c = _fixture_counts(root)
    before = p.read_text(encoding="utf-8")
    line = next(l for l in before.splitlines()
                if f"{c['keyless_public']} 个源等待重建" in l)
    stale_line = line.replace(str(c["keyless_public"]), "80")
    # 锚多处(复制一行、数字改旧):夹具一处不写;数字 80 不在派生集,复检红。
    p.write_text(before.replace(line, stale_line) + "\n" + stale_line + "\n",
                 encoding="utf-8")
    frozen = p.read_text(encoding="utf-8")
    rc = csc.main(["--fix", "--root", str(root)])
    assert rc == 1
    assert p.read_text(encoding="utf-8") == frozen
    out = capsys.readouterr().out
    assert "[人手]" in out and "断言锚 2 处" in out


def test_fix_rerenders_readme_diagrams(tmp_path, capsys):
    """#17:README 数字改写后 SVG 生成物被重出(node 在场;生成物只核不改的老
    约定不破——重出来的是生成器输出,不是 fix_doc 手写)。"""
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    (root / "scripts").mkdir(exist_ok=True)
    shutil.copy(REPO / "scripts/render_readme_diagrams.mjs",
                root / "scripts/render_readme_diagrams.mjs")
    svg = root / "assets/diagrams/pipeline.svg"
    stale = svg.read_text(encoding="utf-8").replace(
        f"{c['keyless_public']} keyless", "80 keyless")
    assert stale != svg.read_text(encoding="utf-8")
    svg.write_text(stale, encoding="utf-8")
    rc = csc.main(["--fix", "--root", str(root)])
    assert rc == 0
    assert f"{c['keyless_public']} keyless" in svg.read_text(encoding="utf-8")


def test_fix_survives_diagram_generator_failure(tmp_path, capsys, monkeypatch):
    """review-2184 R2 / OCR-2184-3:生成器超时或起不来转人手行,--fix 后面的
    FIX 循环、汇总与收尾复检照常跑到,退出码不被异常吞掉。"""
    import subprocess as _sp
    root = _fixture_root(tmp_path)
    c = _fixture_counts(root)
    (root / "scripts").mkdir(exist_ok=True)
    shutil.copy(REPO / "scripts/render_readme_diagrams.mjs",
                root / "scripts/render_readme_diagrams.mjs")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/fake-node")
    monkeypatch.setattr(
        _sp, "run",
        lambda *a, **k: (_ for _ in ()).throw(
            _sp.TimeoutExpired(cmd="node", timeout=60)))
    rc = csc.main(["--fix", "--root", str(root)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "TimeoutExpired" in out and "SVG 没重出" in out
    assert "[source-counts] FIX — 改写" in out
    # OSError 同口径(生成器起不来)。
    monkeypatch.setattr(_sp, "run",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("spawn fail")))
    lines = csc._render_readme_diagrams(root, c)
    assert any("OSError" in line and "SVG 没重出" in line for line in lines)


# ── --fix 尾部固定人写收尾清单(#2150 堆三 / #2187,主会话裁决 1)────────


def test_fix_hand_checklist_disjoint_from_dynamic_report_surface():
    """裁决 1 的边界钉死:固定清单只补动态 [人手] 行覆盖不到的面。

    动态 [人手] 行只报本脚本自己比对 / 上报的配置面(DOC_FILES、
    DOCS_REPO_FILES、PIN_FILES、前端夹具、说法表脚本自身);固定清单每条必须
    带至少一个仓内路径锚,且任何路径锚都不得落进上面那组面——哪天有人把
    机器比对面又抄进固定清单(同源重复计),或条目丢了锚,这条就红。"""
    surface = (set(csc.DOC_FILES) | set(csc.DOCS_REPO_FILES)
               | set(csc.PIN_FILES) | {csc.FRONTEND_FIXTURE_REL,
                                       "scripts/test_check_source_counts.py"})
    for item in csc._HAND_CHECKLIST:
        toks = re.findall(r"[\w./-]+\.(?:py|json|jsonl|txt|md|mjs|yaml|db)", item)
        assert toks, f"#2187:固定清单条目缺路径锚:{item}"
        for t in toks:
            assert t not in surface, \
                f"#2187:固定清单条目与动态 hand list 比对面重复({t}):{item}"
            if t.endswith(".db"):
                continue  # auth.db 在数据卷,不入仓,存在性不查
            assert "/" in t, f"#2187:路径锚要带目录(裸文件名不锚):{t}"
            assert (REPO / t).exists(), f"#2187:固定清单条目路径不存在:{t}"


def test_fix_prints_fixed_hand_checklist_after_dynamic_list(tmp_path, capsys):
    """--fix 尾部在动态 [人手] 行之后追加固定人写收尾清单(提醒,不是判定;
    完整清单单一主人在 .pi/skills/add-intel-source/SKILL.md 的收尾清单节)。
    照 test_pins_value_and_extra_rows_manual_only 造一行真 [人手](0.95→0.5),
    钉顺序:最后一行 [人手] 在第一行 [人写] 之前(否则恒真,review-2189 R2)。"""
    root = _fixture_root(tmp_path)
    _stale_pins(root)
    p = root / _SNAP_REL
    t = p.read_text(encoding="utf-8")
    p.write_text(t.replace('"ipinfo_lite": 0.95', '"ipinfo_lite": 0.5'), encoding="utf-8")
    assert csc.main(["--fix", "--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert "人写收尾清单" in out, "#2187:--fix 尾部没打印固定人写收尾清单"
    assert f"[人写] {csc._HAND_CHECKLIST[0]}" in out
    assert out.count("[人手]") > 0, "夹具没造出动态 [人手] 行,顺序断言空转"
    assert out.rfind("[人手]") < out.find("[人写]"), out


# ---- 名册节写面(#2190,Refs #2150)----

_ROSTER_REL = "backend/ipdb/sources.d/README.md"


def _roster_body_flip(root, old, new):
    p = root / _ROSTER_REL
    t = p.read_text(encoding="utf-8")
    assert old in t
    p.write_text(t.replace(old, new), encoding="utf-8")


def test_roster_report_clean_green(tmp_path, capsys):
    """#2190 用例 1:干净夹具上报告模式零 error(GREEN,名册节核 1 份)。"""
    root = _fixture_root(tmp_path)
    assert csc.main(["--root", str(root)]) == 0
    out = capsys.readouterr().out
    assert "GREEN" in out and "名册节 核 1 份" in out


def test_roster_body_drift_red_fix_restores(tmp_path, capsys):
    """#2190 用例 2:正文句 19 改 18 → 无参红;--fix 写回 19 → 文件恢复、无参绿。"""
    root = _fixture_root(tmp_path)
    p = root / _ROSTER_REL
    before = p.read_text(encoding="utf-8")
    _roster_body_flip(root, "还剩 19 个:", "还剩 18 个:")
    assert csc.main(["--root", str(root)]) == 1
    red = capsys.readouterr().out
    assert "RED" in red and "名册节" in red
    assert csc.main(["--fix", "--root", str(root)]) == 0
    assert "名册节 正文还剩 → 19" in capsys.readouterr().out   # FIX 行留痕(具体行,不再是恒真的「名册节」)
    assert p.read_text(encoding="utf-8") == before


def test_roster_fix_then_report_green(tmp_path):
    """#2190 用例 3:--fix 之后无参跑绿(写腿与比对腿同一定位)。"""
    root = _fixture_root(tmp_path)
    _roster_body_flip(root, "还剩 19 个:", "还剩 18 个:")
    assert csc.main(["--fix", "--root", str(root)]) == 0
    assert csc.main(["--root", str(root)]) == 0


def test_roster_section_missing_manual_only(tmp_path, capsys):
    """#2190 用例 4:整节删掉 → --fix 报人手含「名册节」、零写入、不建节;
    报告模式静默。"""
    root = _fixture_root(tmp_path)
    p = root / _ROSTER_REL
    t = p.read_text(encoding="utf-8")
    cut = t[:t.index("## 存量源留代码名册")] + t[t.index("## 词汇表 v1"):]
    p.write_text(cut, encoding="utf-8")
    frozen = p.read_text(encoding="utf-8")
    assert csc.main(["--fix", "--root", str(root)]) == 0
    out = capsys.readouterr().out
    assert "[人手]" in out and "名册节整节不存在(若为有意整节删除可忽略)" in out
    assert p.read_text(encoding="utf-8") == frozen
    assert csc.main(["--root", str(root)]) == 0


def test_roster_migrated_or_retired_name_red_no_write(tmp_path, capsys):
    """#2190 用例 5(review-2191 R2 可证明版):换名同时把「还剩 19 个:」改 18
    → --fix 报红、漂掉的数字不被写回(名字核对不过 → 整节不写);
    名字不在登记表(已退役/拼错)→ 红行含「不在登记表」。"""
    root = _fixture_root(tmp_path)
    p = root / _ROSTER_REL
    before = p.read_text(encoding="utf-8")
    # danmeuk_tor 还在名册表里;换成已声明源(greensnow)名字 = 已迁移形状
    _roster_body_flip(root, "| danmeuk_tor |", "| greensnow |")
    _roster_body_flip(root, "还剩 19 个:", "还剩 18 个:")
    assert csc.main(["--root", str(root)]) == 1
    red = capsys.readouterr().out
    assert "RED" in red and "greensnow" in red
    assert csc.main(["--fix", "--root", str(root)]) == 1
    after = p.read_text(encoding="utf-8")
    assert "还剩 18 个:" in after, "数字被改写:名字核对不过时守卫失效"
    assert after == before.replace("| danmeuk_tor |", "| greensnow |").replace(
        "还剩 19 个:", "还剩 18 个:")
    # 已退役/拼错分支(registered 之外,review-2191 R2)
    _roster_body_flip(root, "| greensnow |", "| no_such_source |")
    assert csc.main(["--root", str(root)]) == 1
    assert "不在登记表" in capsys.readouterr().out
    assert csc.main(["--fix", "--root", str(root)]) == 1
    assert "不在登记表" in capsys.readouterr().out


def test_roster_unparseable_row_section_not_written(tmp_path, capsys):
    """review-2191 R1:名字格带括注(认不出的表行)→ 整节判锚认不出,
    --fix 零写入 + 人手,不许把偏小的数字静默写下去。"""
    root = _fixture_root(tmp_path)
    p = root / _ROSTER_REL
    before = p.read_text(encoding="utf-8")
    _roster_body_flip(root, "| tor_exits |", "| tor_exits(见 #x) |")
    assert csc.main(["--root", str(root)]) == 1
    red = capsys.readouterr().out
    assert "RED" in red and "或表行认不出" in red
    assert csc.main(["--fix", "--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert "锚认不出" in out and "或表行认不出" in out and "[人手]" in out
    assert p.read_text(encoding="utf-8") == before.replace(
        "| tor_exits |", "| tor_exits(见 #x) |")
    # 缩进行(名字格合法):守卫与计数口径必须同拒(OCR-2191-1 增量)
    _roster_body_flip(root, "| tor_exits(见 #x) |", "  | temp_indent_row |")
    assert csc.main(["--root", str(root)]) == 1
    assert "或表行认不出" in capsys.readouterr().out
    assert csc.main(["--fix", "--root", str(root)]) == 1
    out2 = capsys.readouterr().out
    assert "锚认不出" in out2 and "[人手]" in out2
    assert p.read_text(encoding="utf-8") == before.replace(
        "| tor_exits |", "  | temp_indent_row |")
