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
    monkeypatch.setattr(cic, "SLIM_MODULES", ["_demo"])  # --update-baseline 只登记本仓的模块
    return repo


def _write_baseline(repo: Path, tests: int, scripts: int) -> None:
    import json

    path = repo / "scripts" / "import_contract_baseline.json"
    path.write_text(json.dumps({
        "modules": ["_demo"],
        "counts": {"_demo": {"tests": tests, "scripts": scripts}},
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
