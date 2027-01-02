"""scripts/check_import_contract.py 单测(#2385)。

跑法(工作树根,主检出 backend venv 解释器):
    cd <工作树> && <venv-python> -m pytest -q scripts/test_check_import_contract.py

钉什么:
- 该红时红:tests 里私名 import 条数超过基线,main 退 1 且输出点名模块;
  这是本门唯一的红路径(裁决 Q3 只减不增),棘轮比较翻过来(<= 才红)
  时 test_over_baseline_red 与 test_at_baseline_green 必有一头红。
- 该绿时绿:条数等于基线、少于基线(只减不罚)都退 0。
- 计数形态:import x.y / from x.y import / from ipdb import _x /
  from backend.ipdb._x 四种都算一条;公开名 import 不算。
- 子包深处(OCR-2391-3):import ipdb._pkg._demo / from ipdb._pkg._demo
  也要算——模块搬进子包后,新写的私名 import 走新路径不许绕过棘轮。
- 裸名进子包(review-2391-r2 P1-1):from ipdb._pkg import _demo 也算——
  裸名分支只认 ipdb / backend.ipdb 两种 module 时,这条会漏。
- 基线回路:--update-baseline 落盘后再读,计数一致。
- 基线缺失 / 坏 JSON 都退 2(用法错口径,OCR-2391-2:不与棘轮真红的 1 混)。

第二节(#2388 按包记账):
- 生产语句棘轮:routers 直连超基线红;根绑定形态(from ipdb import _m /
  from backend.ipdb import _m)不计生产语句(裁决①)。
- 包间边棘轮:新边(基线没有)红;同一边条数超基线红;相对导入
  (from . import _m)解析后也算边。
- 伸包登记:越过包根 import 包成员模块、基线没有该条目 → 红;
  登记后绿;语句没了、登记行还在 → 绿 + 可删提示。
- 第二节键缺失也退 2(与 counts 缺失同口径)。
- 一审修复(review-2399-r1,P1-1):待搬 22 模块本体的语句只计边不计生产语句;
  大文件挪成 <包>/__init__.py 后源按父目录归包、边不丢(P1-2);
  L2 深相对伸包也查(P1-3);基线红时 --update-baseline 拒绝重生成、
  --force 才洗(P2-3)。
"""
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import check_import_contract as cic


def make_repo(tmp_path: Path) -> Path:
    """微型仓库:backend/ipdb/_demo.py + tests/scripts 各一条私名 import。"""
    (tmp_path / "backend" / "ipdb").mkdir(parents=True)
    (tmp_path / "backend" / "ipdb" / "_demo.py").write_text("X = 1\n")
    (tmp_path / "backend" / "tests").mkdir(parents=True)
    (tmp_path / "backend" / "tests" / "t.py").write_text("from ipdb import _demo\n")
    (tmp_path / "scripts").mkdir(parents=True)
    (tmp_path / "scripts" / "s.py").write_text("from ipdb._demo import X\n")
    return tmp_path


@pytest.fixture()
def patched(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.setattr(cic, "REPO", repo)
    monkeypatch.setattr(cic, "BASELINE_PATH", repo / "scripts" / "import_contract_baseline.json")
    return repo


def _write_baseline(repo: Path, tests: int, scripts: int) -> None:
    import json

    path = repo / "scripts" / "import_contract_baseline.json"
    path.write_text(json.dumps({
        "counts": {"_demo": {"tests": tests, "scripts": scripts}},
        "package_map": {"_demo": "_demo"},
        "production": {"_demo": {"stmts": 0}},
        "edges": {},
        "存量": {},
    }), encoding="utf-8")


def test_at_baseline_green(patched, capsys):
    _write_baseline(patched, tests=1, scripts=1)
    assert cic.main([]) == 0
    assert "绿" in capsys.readouterr().out


def test_over_baseline_red(patched, capsys):
    """该红时红:多加一条私名 import,棘轮必须退 1 并点名。"""
    _write_baseline(patched, tests=1, scripts=1)
    t = patched / "backend" / "tests" / "t2.py"
    t.write_text("import ipdb._demo as d\n")
    assert cic.main([]) == 1
    out = capsys.readouterr().out
    assert "红" in out and "_demo" in out and "tests" in out


def test_below_baseline_green(patched):
    """只减不罚:删掉 import 变 0 条,不得红。"""
    _write_baseline(patched, tests=1, scripts=1)
    (patched / "backend" / "tests" / "t.py").unlink()
    assert cic.main([]) == 0


def test_import_shapes_counted(tmp_path):
    """四种私名 import 形态各算一条,公开名不算。"""
    make_repo(tmp_path)
    (tmp_path / "backend" / "tests" / "shapes.py").write_text(
        "import ipdb._demo\n"
        "import ipdb._demo as d\n"
        "from ipdb._demo import X\n"
        "from backend.ipdb._demo import X\n"
        "from ipdb._pkg import _demo  # 裸名进子包,也算(P1-1)\n"
        "from ipdb import demo  # 公开名,不算\n"
        "import other._demo  # 不是 ipdb 下的,不算\n"
    )
    assert cic.count_all(tmp_path, ["_demo"])["_demo"]["tests"] == 6


def test_subpackage_deep_path_counted(tmp_path):
    """子包深处的私名路径也算(OCR-2391-3):判定按注释意图,
    ipdb 之后以 module 名结尾的路径都命中,不要求 module 直接挂在 ipdb 下。"""
    make_repo(tmp_path)
    (tmp_path / "backend" / "ipdb" / "_pkg").mkdir()
    (tmp_path / "backend" / "tests" / "deep.py").write_text(
        "import ipdb._pkg._demo\n"
        "from ipdb._pkg._demo import X\n"
        "import backend.ipdb._pkg._demo as d\n"
        "from ipdb._pkg import _demo  # 裸名进子包,也算(P1-1)\n"
    )
    assert cic.count_all(tmp_path, ["_demo"])["_demo"]["tests"] == 5  # t.py 1 + deep.py 3 + 裸名 1


def test_update_baseline_roundtrip(patched, capsys):
    # 名单与映射从现有 JSON 读(P1-4):先落一份种子基线再重生成
    _write_baseline(patched, tests=1, scripts=1)
    assert cic.main(["--update-baseline"]) == 0
    data = cic.load_baseline(cic.BASELINE_PATH)
    assert data["counts"]["_demo"] == {"tests": 1, "scripts": 1}
    assert cic.main([]) == 0


def test_missing_baseline_exit_2(patched):
    """基线文件缺失退 2(用法错口径;SystemExit(字符串) 退 1 会与棘轮真红混)。"""
    with pytest.raises(SystemExit) as exc:
        cic.main([])
    assert exc.value.code == 2


def test_bad_baseline_json_exit_2(patched):
    """基线坏 JSON 退 2(OCR-2391-2):裸 json.loads 会抛 JSONDecodeError
    带 traceback 退 1,和棘轮真红同码。"""
    path = patched / "scripts" / "import_contract_baseline.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        cic.main([])
    assert exc.value.code == 2


def test_self_test():
    assert cic.main(["--self-test"]) == 0


# ---- 第二节(#2388 按包记账)----

SLIM2 = ["_demo", "_demo2"]


def make_repo2(tmp_path: Path) -> Path:
    """第二节微型仓库:_demo2 模块(出边)+ routers 生产语句 + 伸包子包。"""
    repo = make_repo(tmp_path)
    ipdb = repo / "backend" / "ipdb"
    (ipdb / "_demo2.py").write_text("from ipdb._demo import X\n")
    (repo / "backend" / "routers").mkdir()
    (repo / "backend" / "routers" / "q.py").write_text("from ipdb._demo import X\n")
    (ipdb / "_pkg").mkdir()
    (ipdb / "_pkg" / "_inner.py").write_text("I = 1\n")
    (repo / "backend" / "routers" / "p.py").write_text("from ipdb._pkg._inner import I\n")
    return repo


def _write_baseline2(repo: Path, *, stmts=None, edges=None, stock=None,
                     package_map=None, drop=None) -> None:
    """写带第二节的基线。stmts = {模块: 条数};edges = {源: {目标: 条数}};
    stock = {包: [登记行]};package_map = 模块映射(缺省恒等);
    drop = 要去掉的顶节键(测退 2)。"""
    import json

    path = repo / "scripts" / "import_contract_baseline.json"
    counts = {
        "_demo": {"tests": 1, "scripts": 1},   # t.py + s.py(与第一节测试同底)
        "_demo2": {"tests": 0, "scripts": 0},
    }
    prod_keys = sorted({(package_map or {m: m for m in SLIM2})[m] for m in SLIM2})
    prod = {k: {"stmts": sum(v for m, v in (stmts or {}).items()
                            if (package_map or {m: m for m in SLIM2})[m] == k)}
            for k in prod_keys}  # production 按最终包名建桶(P1-4)
    data = {
        "counts": counts,
        "package_map": package_map or {m: m for m in SLIM2},
        "production": prod,
        "edges": edges or {},
        "存量": stock or {},
    }
    for key in drop or []:
        data.pop(key, None)
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


@pytest.fixture()
def patched2(tmp_path, monkeypatch):
    repo = make_repo2(tmp_path)
    monkeypatch.setattr(cic, "REPO", repo)
    monkeypatch.setattr(cic, "BASELINE_PATH", repo / "scripts" / "import_contract_baseline.json")
    return repo


def test_prod_over_baseline_red(patched2, capsys):
    """第二节生产语句棘轮:routers 直连超基线,退 1 点名模块。
    生产语句只计 routers/q.py 一条(22 模块本体的 _demo2.py 只计边,P1-1)。
    """
    _write_baseline2(patched2, stmts={"_demo": 0})
    assert cic.main([]) == 1
    out = capsys.readouterr().out
    assert "红" in out and "_demo: 生产语句 1 条 > 基线 0 条" in out


def test_moved_member_still_counted(patched2, capsys):
    """改名后漏计防线(波次实测①):_demo2 已搬进 _demo 包(map 指向 _demo),
    搬家后新路径语句 from ipdb._demo._demo2 import X 经映射仍落 _demo 桶。
    两条超基线 1 → 红;若按旧名计数会一条都数不到,变假绿。"""
    ipdb = patched2 / "backend" / "ipdb"
    (ipdb / "_demo2.py").unlink()
    pkg = ipdb / "_demo"
    pkg.mkdir()
    (pkg / "_demo2.py").write_text("X = 1\nY = 2\n")
    (patched2 / "backend" / "routers" / "q.py").write_text(
        "from ipdb._demo._demo2 import X\nfrom ipdb._demo._demo2 import Y\n"
    )
    _write_baseline2(patched2, stmts={"_demo": 1},
                     package_map={"_demo": "_demo", "_demo2": "_demo"},
                     stock={"_pkg": [{"target": "ipdb._pkg._inner",
                                      "file": "backend/routers/p.py"}]})
    assert cic.main([]) == 1
    out = capsys.readouterr().out
    assert "_demo: 生产语句 2 条 > 基线 1 条" in out


def test_no_double_count_same_pkg(patched2):
    """双计防线(波次实测②):from ipdb._demo import _demo2 一条语句同时
    命中 _demo(路径尾段)与 _demo2(裸名),两桶同属 _demo 包 → 只记一次。
    基线 2 条(含 _demo2.py 自身一条,现量 _demo2.py 只计边、生产只剩 q.py 一条)→ 绿。"""
    (patched2 / "backend" / "routers" / "q.py").write_text("from ipdb._demo import _demo2\n")
    _write_baseline2(patched2, stmts={"_demo": 2},
                     package_map={"_demo": "_demo", "_demo2": "_demo"},
                     stock={"_pkg": [{"target": "ipdb._pkg._inner",
                                      "file": "backend/routers/p.py"}]})
    assert cic.main([]) == 0


def test_root_binding_not_counted(patched, capsys):
    """裁决①:根绑定形态(from ipdb import _m / from backend.ipdb import _m)
    是搬家后的合法入口,不计生产语句,基线 0 条也绿。"""
    q = patched / "backend" / "routers"
    q.mkdir()
    (q / "q.py").write_text("from ipdb import _demo\n")
    (q / "r.py").write_text("from backend.ipdb import _demo\n")
    _write_baseline(patched, tests=1, scripts=1)
    assert cic.main([]) == 0
    assert "红" not in capsys.readouterr().out


def test_new_edge_red(patched2, capsys):
    """第二节包间边:基线没有的边出现即红(不设基线就没有余地)。"""
    _write_baseline2(patched2, stmts={"_demo": 2})  # q.py + _demo2.py 各一条,留足余地
    assert cic.main([]) == 1
    out = capsys.readouterr().out
    assert "红" in out and "包间边 _demo2→_demo: 基线没有" in out


def test_edge_over_baseline_red(patched2, capsys):
    """同一条边条数超基线也红:再补一条 import,2 > 1。"""
    f = patched2 / "backend" / "ipdb" / "_demo2.py"
    f.write_text("from ipdb._demo import X\nfrom ipdb._demo import Y\n")
    _write_baseline2(patched2, stmts={"_demo": 3}, edges={"_demo2": {"_demo": 1}})
    assert cic.main([]) == 1
    out = capsys.readouterr().out
    assert "红" in out and "包间边 _demo2→_demo: 2 条 > 基线 1 条" in out


def test_relative_import_edge(patched2, capsys):
    """相对导入解析后也算边:from . import _demo 出边 _demo2→_demo,
    基线登记 1 条 → 绿,且绿行报包间边 1 条(去掉相对解析的变异
    会让边数成 0,本条即红——只减不增的棘轮对消失面只给提示,所以必须点数)。"""
    f = patched2 / "backend" / "ipdb" / "_demo2.py"
    f.write_text("from . import _demo\n")
    _write_baseline2(patched2, stmts={"_demo": 1}, edges={"_demo2": {"_demo": 1}},
                     stock={"_pkg": [{"target": "ipdb._pkg._inner",
                                      "file": "backend/routers/p.py"}]})
    assert cic.main([]) == 0
    assert "包间边 1 条" in capsys.readouterr().out


def test_unregistered_reachin_red(patched2, capsys):
    """伸包未登记:越过包根 import 包成员模块,基线没有该条目 → 红。"""
    _write_baseline2(patched2)
    assert cic.main([]) == 1
    out = capsys.readouterr().out
    assert "红" in out and "伸包未登记: ipdb._pkg._inner <- backend/routers/p.py" in out


def test_registered_reachin_green(patched2):
    """登记后绿:伸包条目进了基线存量节不拦。"""
    row = {"target": "ipdb._pkg._inner", "file": "backend/routers/p.py"}
    _write_baseline2(patched2, stmts={"_demo": 2}, edges={"_demo2": {"_demo": 1}},
                     stock={"_pkg": [row]})
    assert cic.main([]) == 0


def test_stock_row_gone_green(patched2, capsys):
    """登记行对应的语句没了:绿(不罚),但提示行可删。"""
    (patched2 / "backend" / "routers" / "p.py").unlink()
    row = {"target": "ipdb._pkg._inner", "file": "backend/routers/p.py"}
    _write_baseline2(patched2, stmts={"_demo": 2}, edges={"_demo2": {"_demo": 1}},
                     stock={"_pkg": [row]})
    assert cic.main([]) == 0
    out = capsys.readouterr().out
    assert "红" not in out and "伸包旧账行可删: ipdb._pkg._inner <- backend/routers/p.py" in out


def test_module_internal_stmt_not_production(patched2):
    """P1-1(review-2399-r1,任务书 §2.1):待搬 22 模块本体的语句只计边、
    不计生产语句——_demo2.py 里两条直连各记一条边,但不落 _demo 生产桶;
    把 22 模块内部叶路径算进生产桶的变异会让 production["​_demo"] 变 3。"""
    (patched2 / "backend" / "ipdb" / "_demo2.py").write_text(
        "from ipdb._demo import X\nfrom ipdb._demo import Y\n")
    scan = cic.scan_section2(patched2, SLIM2, {m: m for m in SLIM2})
    assert scan["production"]["_demo"] == 1  # 只有 routers/q.py 一条
    assert scan["edges"][("_demo2", "_demo")] == 2


def test_init_py_edge_source_still_counted(patched2):
    """P1-2(review-2399-r1):大文件挪成 <包>/__init__.py 后 stem 不再是
    模块名,源按父目录归包,出边仍在——按文件名认源的变异会让这条边消失。"""
    ipdb = patched2 / "backend" / "ipdb"
    (ipdb / "_demo.py").unlink()
    pkg = ipdb / "_demo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("from ipdb._demo2 import X\n")
    pmap = {"_demo": "_demo", "_demo2": "_demo2"}
    scan = cic.scan_section2(patched2, SLIM2, pmap)
    assert scan["edges"][("_demo", "_demo2")] == 1


def test_l2_relative_reachin_red(patched2, capsys):
    """P1-3(review-2399-r1):L2 深相对也查伸包——包内文件
    from .._sources._inner import I 是跨包借用,基线没登记 → 红;
    恢复 level >= 2 早退的变异会让这条变绿。"""
    ipdb = patched2 / "backend" / "ipdb"
    (ipdb / "_sources").mkdir()
    (ipdb / "_sources" / "_inner.py").write_text("I = 1\n")
    (ipdb / "_pkg" / "_deeper.py").write_text("from .._sources._inner import I\n")
    _write_baseline2(patched2, stmts={"_demo": 2}, edges={"_demo2": {"_demo": 1}},
                     stock={"_pkg": [{"target": "ipdb._pkg._inner",
                                      "file": "backend/routers/p.py"}]})
    assert cic.main([]) == 1
    out = capsys.readouterr().out
    assert "伸包未登记: ipdb._sources._inner <- backend/ipdb/_pkg/_deeper.py" in out


def test_section2_baseline_missing_exit_2(patched):
    """第二节键缺失也退 2(与 counts 缺失同口径):老格式基线不收。"""
    import json

    path = patched / "scripts" / "import_contract_baseline.json"
    path.write_text(json.dumps({"modules": ["_demo"],
                                "counts": {"_demo": {"tests": 0, "scripts": 0}}}),
                    encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        cic.main([])
    assert exc.value.code == 2


def test_decrease_green_and_hint(patched2, capsys):
    """只减不罚 + 提示:基线 2 条现量 1 条,绿并打可下调提示。"""
    (patched2 / "backend" / "routers" / "q.py").unlink()
    _write_baseline2(patched2, stmts={"_demo": 2}, edges={"_demo2": {"_demo": 1}},
                     stock={"_pkg": [{"target": "ipdb._pkg._inner",
                                      "file": "backend/routers/p.py"}]})
    assert cic.main([]) == 0
    out = capsys.readouterr().out
    assert "红" not in out and "_demo 生产语句可下调到 0" in out
