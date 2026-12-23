"""守卫:#1904 — 数据目录清点 fixture 的写入归因。

#1151 的会话收尾清点盯的是共享真目录;同一台机器上别的会话 / 脚本
(另一条车道的门、ops 定时器)同时在写时,差异全被记到本会话头上
误报 error(#1859 票 A 的门实测 7516 passed, 1 error)。修法
(backend/tests/conftest.py #1904 段):sessionstart 装 sys.addaudithook
只记录本进程往被盯目录的写类操作,收尾只判「归到本进程头上」的差异;
外部写入者的差异降为 warning,不算错。

E2E 用子 pytest 会话验证:子会话的 conftest 是仓里真 conftest 的拷贝,
放进 tmp 假 repo(<tmp>/proj/backend/{data,tests}/,data 里放一个 .ptr
触发清点),外部写入者是子会话里再起的一个独立进程——两进程同时写
同一个 data 目录。外部写入分支(#1904 修前必红)与本会话自写分支
(修前修后都必红,#1151 原义保留)各跑一个子会话。
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

_REAL_CONFTEST = Path(__file__).resolve().parent.parent / "conftest.py"
_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent  # 子进程 import ipdb 用

_EXTERNAL_WRITER_TEST = """
import os
import subprocess
import sys

def test_peer_session_writes_same_data_dir():
    data = os.environ["CHILD_DATA_DIR"]
    subprocess.run(
        [sys.executable, "-c",
         "open(r'" + data + "/other_session_file.ptr', 'w').write('9')"],
        check=True)
"""

_OWN_WRITE_TEST = """
import os

def test_this_session_leaks_into_data_dir():
    with open(os.path.join(os.environ["CHILD_DATA_DIR"],
                           "leaked_by_session.ptr"), "w") as f:
        f.write("x")
"""

# P1-1 证红:py-lmdb 在 C 层直接 open(),审计钩子看不见;conftest 包了
# 公开名 lmdb.open 后,经 lmdb 写被盯目录的库也要归到本会话头上必红。
_LMDB_WRITE_TEST = """
import os
import lmdb

def test_lmdb_write_into_data_dir():
    env = lmdb.open(os.path.join(os.environ["CHILD_DATA_DIR"], "leakdb"),
                    map_size=1 << 20)
    with env.begin(write=True) as txn:
        txn.put(b"k", b"v")
    env.close()
"""


def _run_child_session(child_test_src: str) -> subprocess.CompletedProcess:
    """子会话:tmp 假 repo + 真 conftest 拷贝 + 一条注入用例。
    外部写入者 = 用例内再起的独立进程;两条用例互不混用 data 目录。"""
    with tempfile.TemporaryDirectory(prefix="1904-guard-") as td:
        proj = Path(td) / "proj"
        data = proj / "backend" / "data"
        tests = proj / "backend" / "tests"
        tests.mkdir(parents=True)
        data.mkdir(parents=True)
        # 清点要盯到这个目录:规则一是 conftest 上两级 /data,规则二
        # (祖先链找含 .ptr 的 backend/data)同口径,放一个种子 .ptr。
        (data / "seed.lmdb.ptr").write_text("3")
        shutil.copy(_REAL_CONFTEST, tests / "conftest.py")
        (tests / "test_child.py").write_text(child_test_src)
        env = dict(os.environ)
        env["CHILD_DATA_DIR"] = str(data)
        env["PYTHONPATH"] = str(_BACKEND_DIR)  # conftest 里的 autouse 夹具 import ipdb
        env.pop("IP_RADAR_ACCEPT_REAL_DATA", None)
        # P2-1(review-1906-r2):钩子开关不继承——子会话必须照常装钩子,
        # 否则外部带着 =0 的环境跑全量时三条必红测试假红。
        env.pop("IP_RADAR_WRITE_AUDIT_HOOK", None)
        return subprocess.run(
            [sys.executable, "-m", "pytest", str(tests), "-q",
             "-p", "no:cacheprovider"],
            cwd=str(proj), env=env, capture_output=True, text=True,
            timeout=300)


def test_external_writer_does_not_fail_session(capsys):
    """并发写入者(别的进程写同一个 data 目录)不再让收尾清点报 error。"""
    result = _run_child_session(_EXTERNAL_WRITER_TEST)
    out = result.stdout + result.stderr
    assert result.returncode == 0, out
    assert "被盯数据目录在测试会话期间" not in out


def test_own_write_still_fails_session():
    """本会话自己往被盯目录写,收尾清点必红(#1151 原义,#1904 保留)。"""
    result = _run_child_session(_OWN_WRITE_TEST)
    out = result.stdout + result.stderr
    assert result.returncode != 0, out
    assert "被盯数据目录在测试会话期间被本会话改动" in out


def test_lmdb_write_still_fails_session():
    """本会话经 py-lmdb 写被盯目录的库(data.mdb),必红(P1-1)。
    修前(未包 lmdb.open)该差异无归因 → 降为 warning → 会话绿;
    修后 lmdb.open 包装把 <path>/data.mdb 记入台账 → error。"""
    result = _run_child_session(_LMDB_WRITE_TEST)
    out = result.stdout + result.stderr
    assert result.returncode != 0, out
    assert "被盯数据目录在测试会话期间被本会话改动" in out
    assert "leakdb/data.mdb" in out


# P1-1(review-1906-r2)证红:Path 对象写入。CPython 3.12.3 实测 open
# 事件参数已是 str,但 _record_write_target 仍 os.fspath 统一——这条测试
# 钉住「无论 io.open 内部怎么传,Path 写入必归本会话必红」。
_PATHLIB_WRITE_TEST = """
import os
from pathlib import Path

def test_pathlib_write_into_data_dir():
    Path(os.environ["CHILD_DATA_DIR"], "leaked_by_pathlib.ptr").write_text("x")
"""


def test_pathlib_write_still_fails_session():
    """本会话用 Path 对象 write_text 往被盯目录写,收尾清点必红(P1-1)。"""
    result = _run_child_session(_PATHLIB_WRITE_TEST)
    out = result.stdout + result.stderr
    assert result.returncode != 0, out
    assert "被盯数据目录在测试会话期间被本会话改动" in out
    assert "leaked_by_pathlib.ptr" in out
