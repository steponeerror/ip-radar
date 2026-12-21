"""scripts/fix_feeds_manifest.py 自测(#1796;tmp 副本上测,不碰真清单)。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fix_feeds_manifest as ffm   # noqa: E402


def _setup(tmp_path: Path, manifest_text: str = "https://a.example/x.csv # old_src\n"):
    manifest = tmp_path / "feeds.txt"
    manifest.write_text(manifest_text, encoding="utf-8")
    decls = tmp_path / "sources.d"
    decls.mkdir()
    return manifest, decls


def _decl(decls: Path, name: str, url: str):
    (decls / f"{name}.yaml").write_text(
        f"name: {name}\nurl: {url}\n", encoding="utf-8")


def test_missing_row_appended_with_group_header(tmp_path):
    manifest, decls = _setup(tmp_path)
    _decl(decls, "new_src", "https://b.example/feed.txt")
    added = ffm.fix_manifest(manifest, decls)
    assert added == [("https://b.example/feed.txt", "new_src")]
    text = manifest.read_text(encoding="utf-8")
    assert ffm.GROUP_HEADER in text
    assert "https://b.example/feed.txt # new_src\n" in text
    assert "https://a.example/x.csv # old_src\n" in text   # 已有行不动


def test_existing_pair_not_duplicated(tmp_path):
    text = "https://a.example/x.csv # old_src\n"
    manifest, decls = _setup(tmp_path, text)
    _decl(decls, "old_src", "https://a.example/x.csv")
    assert ffm.missing_rows(manifest, decls) == []
    assert ffm.fix_manifest(manifest, decls) == []
    assert manifest.read_text(encoding="utf-8") == text   # 幂等,零改动


def test_no_url_declaration_skipped(tmp_path):
    manifest, decls = _setup(tmp_path)
    (decls / "a.yaml").write_text("name: no_url\n", encoding="utf-8")   # 缺 url 键
    assert ffm.missing_rows(manifest, decls) == []


def test_check_mode_reports_missing_exit_1(tmp_path, capsys):
    manifest, decls = _setup(tmp_path)
    _decl(decls, "new_src", "https://b.example/feed.txt")
    rc = ffm.main(["--manifest", str(manifest), "--declarations-dir", str(decls),
                   "--check"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "缺 1 行" in out and "https://b.example/feed.txt # new_src" in out
    assert ffm.GROUP_HEADER not in manifest.read_text(encoding="utf-8")   # --check 不改文件


def test_check_mode_zero_missing_exit_0(tmp_path, capsys):
    manifest, decls = _setup(tmp_path)
    rc = ffm.main(["--manifest", str(manifest), "--declarations-dir", str(decls),
                   "--check"])
    assert rc == 0
    assert "缺行 0" in capsys.readouterr().out


def test_manifest_name_parsing_matches_libsh(tmp_path):
    """解析口径钉子:标源名取 # 后首词、截到首个非 [a-z0-9_](同 extract_feed_urls -t)。"""
    rows = ffm.parse_manifest(
        "https://x/y.txt # src_one(带括号注)\n"
        "# group header\n"
        "https://z/w.csv\n"
        "https://q/r.txt # Has-Uppercase\n")
    assert ("https://x/y.txt", "src_one") in rows      # 首词,括号截断
    assert ("https://z/w.csv", "") in rows             # 无注释 = 无标源
    assert ("https://q/r.txt", "") in rows             # 大写开头 → 异形,记无标源
