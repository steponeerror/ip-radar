"""audit_same_start.py 命令行面测试(#476:同起点盘点只留一份,接入关改用本脚本;
#575 步 2 降级为信息性:同起点组照列,退出码恒 0;配置错误 2)。

脚本层契约(subprocess 真跑,数据目录 tmp_path;脚本自己把 IP_RADAR_DATA_DIR
定到 --data 再导 ipdb,原始文件缺席的源走 SKIPPED,零网络零写入):
- `--sources` 点名的源没登记、或登记了但禁用 → ERROR 行 + 退出码 2
  (配置错误档;#575 步 2 前是 rc1 违例档,rc1 随「碰撞=违例」语义一并退役。
  「审不了」判不合格只在名字层面成立;原始数据文件不在数据目录里时是
  SKIPPED 放行、退出码 0——接入关沙箱目前没有候选源的数据文件,这道门
  在轮内实际不审,补法见 #479);
- `--sources` 给了但切出空清单(如 `,`)→ ERROR 行 + 退出码 2,不回落全量;
- 点名单源时输出里只有这一个源的数据行,其余源零行(不被重建);
- 同起点碰撞(同 start 异 prefixlen)→ SAME_START_GROUPS 信息行 + 退出码 0
  (#575 步 2:新键格式下同起点异长各占一键,是常态不是违例);
- 某个源 rebuild() 抛错 → ERROR 行 + 退出码 2(步 2 返工:审到一半炸了
  不是信息,不能静默 0 放行);
- #479(裁决主次对调后甲为主):`--sources` 点名源的原始文件不在数据目录
  → ERROR no raw file 行 + 退出码 1(门红,不再 SKIPPED 放行);
- 原始文件超过 --max-raw-bytes → ERROR not audited 行 + 退出码 1
  (审计在进程内 rebuild,大文件会超时/被内存杀,明确说没审到);全量模式
  缺文件仍 SKIPPED 放行、退出码 0(生产上有的源就是没文件,不该红);
- #479 乙:--skip-large 在场时超阈降级 SKIPPED not audited 行 + 退出码 0
  (定时健康腿专用:超阈只落日志不开票);
- 不给 `--sources` 时全部登记源都出现在输出里(缺省行为不变)。
"""
import json
import os
import subprocess
import sys
from pathlib import Path

from ipdb._registry import sources

# #556 9b:私名 _sources 已撤,公开读门快照做模块级别名(只读遍历)
_sources = sources()

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SCRIPT = _REPO_ROOT / "scripts" / "audit_same_start.py"

# 逐行解析的启用源(IpListSource):原始文件放 tmp 数据目录即可走通 rebuild,
# spy 在 rebuild_dual_family 模块属性上截流,不落任何 LMDB 件。
_PLAIN_SOURCE = "binarydefense"
_PLAIN_FILE = "binarydefense_banlist.txt"


def _run(data_dir: Path, *extra: str) -> subprocess.CompletedProcess:
    # 摘掉两个会透进子进程的环境变量:IP_RADAR_DATA_DIR 会被脚本 --data 覆盖
    # 但仍不留给外层噪声;SOURCE_STATE_PATH 优先于 <data_dir>/source_state.json
    # (backend/ipdb/_paths.py),外层一旦导出,禁用用例就读到别的文件了。
    env = {k: v for k, v in os.environ.items()
           if k not in ("IP_RADAR_DATA_DIR", "SOURCE_STATE_PATH")}
    return subprocess.run(
        [sys.executable, str(_SCRIPT), "--data", str(data_dir), *extra],
        capture_output=True, text=True, timeout=300, env=env)


def _data_lines(out: str) -> list[str]:
    """输出里的逐源数据行:排除表头(auditing…)、汇总(--- summary)、
    违例明细(四空格缩进)与脚本级 ERROR 行,余下都是「源名: …」行。"""
    return [l for l in out.splitlines()
            if l.strip()
            and not l.startswith(("auditing", "--- summary", "ERROR:"))
            and not l.startswith("    ")]


def test_rebuild_error_rc2(tmp_path):
    """步 2 返工(评审必改 1):某个源的 rebuild() 抛错 → ERROR 行 + rc 2。
    同起点组仍是信息性 rc0,但「审到一半炸了」不能静默放行——接入关把
    非 0 当红。制造方式:原始文件路径是个目录,rebuild() 打开时抛
    IsADirectoryError(exists() 为真,不走 SKIPPED 档)。"""
    d = tmp_path / _PLAIN_FILE
    d.mkdir()
    r = _run(tmp_path, "--sources", _PLAIN_SOURCE)
    assert r.returncode == 2
    assert "ERROR" in r.stdout
    assert "IsADirectoryError" in r.stdout
    assert f"{_PLAIN_SOURCE}: ERROR" in r.stdout


def test_sources_unknown_or_disabled_error_rc2(tmp_path):
    """点名没登记的名字 → rc2 + ERROR;登记了但禁用 → rc2 + ERROR(#476 裁决:
    接入关「审不了」= 不合格;#575 步 2 起归配置错误档 rc2,原 rc1 违例档
    退役)。禁用面走 source_state.json 的 disabled 键
    (注册表导入时经 _paths.source_state_path() 读同一数据目录)。"""
    r = _run(tmp_path, "--sources", "no_such_source")
    assert r.returncode == 2
    assert "ERROR" in r.stdout
    assert "no_such_source" in r.stdout
    # 两种文案不混(评审建议1):实现若把两种报错写成一样,这里必须转红。
    assert "not registered" in r.stdout
    assert "not enabled" not in r.stdout

    (tmp_path / "source_state.json").write_text(
        '{"disabled": ["binarydefense"]}', encoding="utf-8")
    r = _run(tmp_path, "--sources", "binarydefense")
    assert r.returncode == 2
    assert "ERROR" in r.stdout
    assert "not enabled" in r.stdout
    assert "not registered" not in r.stdout


def test_sources_single_scopes_rebuild(tmp_path):
    """点名单源:只有它的数据行;别的源一行都不出现(连 SKIPPED 都没有)。"""
    (tmp_path / _PLAIN_FILE).write_text(
        "203.0.113.5\n198.51.100.7\n", encoding="utf-8")
    r = _run(tmp_path, "--sources", _PLAIN_SOURCE)
    assert r.returncode == 0
    lines = _data_lines(r.stdout)
    assert len(lines) == 1, lines
    assert lines[0].startswith(
        f"{_PLAIN_SOURCE}: rows=2 keys=2 NO_SAME_START_GROUPS")
    for s in _sources:
        if s.name != _PLAIN_SOURCE:
            assert f"{s.name}:" not in r.stdout
    # 零写入断言(评审建议3):spy 若失效,子进程会在这个数据目录落
    # LMDB 纪元目录和旁证文件——目录里只允许那个原始文件。
    assert sorted(p.name for p in tmp_path.iterdir() if p.name != "data") == [_PLAIN_FILE]   # "data"=每测数据目录夹具所建(card4 U1)


def test_same_start_collision_informational_rc0(tmp_path):
    """同 start 异 prefixlen 两行 → SAME_START_GROUPS 信息行 + rc0(#575 步 2:
    新键格式下同起点异长各占一键、两条都存,是常态不是违例;接入关的碰撞
    样本形态:逐行解析源的数据文件里同起点两行长短不一)。"""
    (tmp_path / _PLAIN_FILE).write_text(
        "203.0.113.0/24\n203.0.113.0/25\n", encoding="utf-8")
    r = _run(tmp_path, "--sources", _PLAIN_SOURCE)
    assert r.returncode == 0
    assert "SAME_START_GROUPS=1" in r.stdout
    assert "203.0.113.0/24 & 203.0.113.0/25" in r.stdout


def test_no_sources_flag_lists_all_registered(tmp_path):
    """不给 --sources:全部登记源(此处全启用,tmp 目录无
    source_state.json;#1747 起 greensnow/ip2proxy 两个许可停用(代码钉死)源
    被 CLI 计入 disabled skipped,不逐行列名)中,启用的都出现在输出里,
    缺席原始文件的走 SKIPPED 行。"""
    from ipdb._registry import _LICENSE_DISABLED
    r = _run(tmp_path)
    assert r.returncode == 0
    n_enabled = len(_sources) - len(_LICENSE_DISABLED)
    assert f"auditing {n_enabled} enabled sources" in r.stdout
    assert f"({len(_LICENSE_DISABLED)} disabled skipped" in r.stdout
    for s in _sources:
        if s.name in _LICENSE_DISABLED:
            continue
        assert f"{s.name}:" in r.stdout


def test_sources_missing_raw_file_rc1(tmp_path):
    """#479:点名源的原始文件不在数据目录 → ERROR no raw file 行 + rc1(门红)。
    修前 = SKIPPED 放行 rc0,接入关第三道门历史六轮全空转(评审①查实);
    裁决(2026-11-28,主次对调后甲为主):沙箱必须真审,缺文件 = 实现提示词
    硬规定没执行,要让门红。全量模式的 SKIPPED 放行不变(见全量用例)。"""
    r = _run(tmp_path, "--sources", _PLAIN_SOURCE)
    assert r.returncode == 1
    assert f"{_PLAIN_SOURCE}: ERROR no raw file ({_PLAIN_FILE})" in r.stdout
    assert "--- summary" in r.stdout  # 逐源活着,盘点照常收尾


def test_over_max_raw_bytes_rc1(tmp_path):
    """#479:原始文件超过 --max-raw-bytes → ERROR not audited 行 + rc1。
    审计在进程内 src.rebuild() 拦 records 流,大文件会撞接入门超时或被内存杀——
    「明确说没审到」比静默放行诚实。阈值面走 --max-raw-bytes 显式给小值。"""
    payload = "203.0.113.5\n198.51.100.7\n"  # 25 字节
    (tmp_path / _PLAIN_FILE).write_text(payload, encoding="utf-8")
    r = _run(tmp_path, "--sources", _PLAIN_SOURCE, "--max-raw-bytes", "4")
    assert r.returncode == 1
    assert f"{_PLAIN_SOURCE}: ERROR not audited: {len(payload)} > 4 bytes" in r.stdout


def test_skip_large_downgrades_to_skipped_rc0(tmp_path):
    """#479 乙:--skip-large 在场时超阈降级 SKIPPED not audited 行 + rc0(定时健康腿
    专用:超阈只落日志不开票,rc 不红;接入门不带本旗仍 ERROR rc1,见上条)。
    修批评审必改2:同跑加 --json 并断言工件键——审计真跑要能落机器可读件
    (月轮 same-start-audit 腿吃它;P0-2 曾因脚本缺 import json 落盘必炸
    NameError,工件写不出来,装上就是每月红,现有用例从没传过 --json 才
    全绿)。"""
    payload = "203.0.113.5\n198.51.100.7\n"  # 25 字节
    (tmp_path / _PLAIN_FILE).write_text(payload, encoding="utf-8")
    artifact = tmp_path / "same-start-audit" / "audit.json"
    r = _run(tmp_path, "--sources", _PLAIN_SOURCE, "--max-raw-bytes", "4",
             "--skip-large", "--json", str(artifact))
    assert r.returncode == 0
    assert f"{_PLAIN_SOURCE}: SKIPPED not audited: {len(payload)} > 4 bytes" in r.stdout
    assert "ERROR" not in r.stdout
    # 工件真落盘(修批评审必改2):顶层计数键 + 逐源行都在,
    # 超阈降级计 skipped、rc 0 面盘点完成即落盘(证据不灭)。
    doc = json.loads(artifact.read_text(encoding="utf-8"))
    assert doc["schema"] == "same-start-audit/1"
    assert doc["skipped"] == 1
    assert doc["errored"] == 0 and doc["not_audited"] == 0
    assert [s["status"] for s in doc["sources"]] == ["oversize"]
    assert doc["sources"][0]["name"] == _PLAIN_SOURCE


def test_full_mode_missing_raw_file_still_skipped_rc0(tmp_path):
    """#479 反面:全量模式(没给 --sources)缺文件保持 SKIPPED 放行 + rc0。
    生产数据目录上有的源就是没文件(密钥源/目录型源),定时腿不该红。"""
    r = _run(tmp_path)
    assert r.returncode == 0
    assert f"{_PLAIN_SOURCE}: SKIPPED no raw file ({_PLAIN_FILE})" in r.stdout
    assert "ERROR" not in r.stdout


def test_full_mode_missing_dir_member_skipped_rc0(tmp_path):
    """#986:目录型源(cloud_ranges)目录在但缺成员文件 → 全量模式逐缺员
    SKIPPED missing member 行 + rc0,JSON 工件记 no_member 计入 skipped。
    修前 = _raw_size 对预期成员 stat 直接 FileNotFoundError,整条审计炸掉、
    工件也不落(证据不灭破)。数据目录只造 cloud_ranges/ 一个成员文件
    (aws.json),vultr.csv 等 _FEEDS 其余成员缺席;该源 SKIPPED 后继续,
    不影响其余源。"""
    d = tmp_path / "cloud_ranges"
    d.mkdir()
    (d / "aws.json").write_text('{"aws": ["203.0.113.0/24"]}', encoding="utf-8")
    artifact = tmp_path / "audit.json"
    r = _run(tmp_path, "--json", str(artifact))
    assert r.returncode == 0
    assert "cloud_ranges: SKIPPED missing member" in r.stdout
    assert "vultr.csv" in r.stdout
    doc = json.loads(artifact.read_text(encoding="utf-8"))
    # #986 评审 P1-2:skipped 按工件自己算,钉住 no_member 计入计数
    # (只写 >=1 的话,把 no_member 从计数里删掉其他 no_raw 照样垫绿)。
    expected = sum(1 for s in doc["sources"]
                   if s["status"] in ("no_raw", "oversize", "no_member"))
    assert doc["skipped"] == expected
    row = next(s for s in doc["sources"] if s["name"] == "cloud_ranges")
    assert row["status"] == "no_member"
    assert "vultr.csv" in row["file"]


def test_named_mode_missing_dir_member_rc1(tmp_path):
    """#986:点名模式(接入关)目录型源缺成员 → ERROR 行 + rc1(#479 语义:
    接入关必须真审,缺数据 = 门红)。"""
    d = tmp_path / "cloud_ranges"
    d.mkdir()
    (d / "aws.json").write_text("{}", encoding="utf-8")
    r = _run(tmp_path, "--sources", "cloud_ranges")
    assert r.returncode == 1
    assert "cloud_ranges: ERROR" in r.stdout
    assert "vultr.csv" in r.stdout


def test_sources_empty_list_rc2(tmp_path):
    """给了 --sources 但切出空清单(`,` / 全空白)→ rc2 + ERROR,不静默回落
    「全部启用源」(#476 评审建议5:回落会让人以为在审点名源,实际跑了全量)。"""
    r = _run(tmp_path, "--sources", ",")
    assert r.returncode == 2
    assert "ERROR" in r.stdout
    # 没回落:连审计表头都不该出现。
    assert "auditing" not in r.stdout


def _load_audit_module():
    """进程内加载脚本模块(导入零副作用:spy/registry 都在函数内延迟导入)。"""
    import importlib.util
    spec = importlib.util.spec_from_file_location("audit_same_start", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_raw_size_sums_directory_source_files(tmp_path):
    """修批评审建议 5:目录型源的阈值是空转的——_path 是目录、st_size 恒
    4096,再大也过阈。_raw_size 对 _data_files() 求和:目录型假源两文件各
    20 字节 → 40(阈 30 不过阈,阈 40 恰好过;超阈分支的 rc1/SKIPPED 语义
    与文件源同,已由上面 subprocess 用例覆盖);单文件源同旧值(底座缺省
    _data_files()=[_path])。变异面:_raw_size 改回 _path.stat().st_size
    → 本用例红(4096 ≠ 40)。"""
    mod = _load_audit_module()
    d = tmp_path / "dir_src_data"
    d.mkdir()
    f1 = d / "a.list"
    f2 = d / "b.list"
    f1.write_text("x" * 20, encoding="utf-8")
    f2.write_text("y" * 20, encoding="utf-8")

    class _DirSrc:
        name = "dir_src"
        _path = d  # 目录型源:_path 指目录
        def _data_files(self):
            return [f1, f2]

    size = mod._raw_size(_DirSrc())
    assert size == 40
    assert size > 30   # 阈 30 → 不过阈(计「审不了」)
    assert size <= 40  # 阈 40 → 过阈(照常审)

    class _FileSrc:
        name = "file_src"
        _path = f1  # 单文件源:_path 指文件
        def _data_files(self):
            return [f1]

    assert mod._raw_size(_FileSrc()) == 20


def test_raw_size_skips_vanished_member_stat_race(tmp_path):
    """#1193 终审 P2:exists() 过了、stat() 之前文件被删,同一个窗口还在——
    exists()+stat() 两步不原子。假成员:exists() 报 True、stat() 抛
    FileNotFoundError(成员检查到 stat 之间消失的最小复现)。修前
    `sum(... if p.exists())` 对它 stat 直接 FileNotFoundError 整条炸;
    修后 try/except FileNotFoundError 跳过,方向同旧兜底:缺的算 0、
    阈值更容易放过(审计多跑而非少跑)。"""
    mod = _load_audit_module()
    f1 = tmp_path / "a.list"
    f1.write_text("x" * 20, encoding="utf-8")

    class _Vanishing:
        # 模拟 exists() 通过后、stat() 前被删的成员(只实现 _raw_size 摸的两个方法)
        def exists(self):
            return True

        def stat(self):
            raise FileNotFoundError(2, "No such file or directory")

    class _Src:
        name = "race_src"
        _path = f1
        def _data_files(self):
            return [f1, _Vanishing()]

    assert mod._raw_size(_Src()) == 20
