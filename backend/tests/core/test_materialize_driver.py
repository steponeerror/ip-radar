"""物化驱动回归门(#1071 修批 P1-2):scripts/materialize_source.sh 的
内联 driver 必须经 ipdb._strkeys.rebuild_with_keys 建键库 —— 带键源走
src.rebuild() 会漏建键库,键探针验收随后 NO-KEYS(复现读数见 #1071 修批
任务书第 0 节 P1-2)。本文件两层:驱动段源码做 AST 断言(照
test_registry_front_door.py 读生产文件的写法);再用假解释器真跑脚本,核对
证据索引指针断言、回滚指引与退出码的先后(#1057)。
"""
import ast
import os
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "scripts" / "materialize_source.sh"

# 假解释器:驱动段(-c)照 T2_DRIVER_OUT 回显元数据后按 T2_DRIVER_RC 退出,
# 哨兵(-m ipdb._eval --sentinel)按 T2_SENTINEL_RC 退出;每次调用把参数
# 逐行记进 T2_PY_LOG。
_STUB_PY = r'''#!/usr/bin/env bash
printf '%s\n' "$@" >> "$T2_PY_LOG"
case "$*" in
  *--keyed-overlap*) exit "${T2_OVERLAP_RC:-0}";;  # 键级重合探针(#1859 票 C)
  *--segment\ sentinel*) echo "T2-SENTINEL-MARKER 20/20 sentinel report"; exit "${T2_SENTINEL_RC:-0}";;
  *mem_budget_mb*) echo 500; exit 0;;  # 预算预读(-c)恒 500
esac
if [ "$1" = "-c" ] || [[ "$*" == *--segment\ driver* ]]; then
  # 真 mem_ticket 下驱动段输出落 --stdout-file;桩直接回显(#1864 量具包裹)。
  cat "$T2_DRIVER_OUT"
  exit "${T2_DRIVER_RC:-0}"
fi
exit "${T2_SENTINEL_RC:-0}"
'''


def _setup_stub(tmp_path, driver_out, sentinel_rc=0, driver_rc=0):
    """注入假 IP_RADAR_PYTHON 与假数据目录,返回 (env, 调用日志路径)。"""
    stub = tmp_path / "fake-python.sh"
    stub.write_text(_STUB_PY)
    stub.chmod(0o755)
    log = tmp_path / "pycalls.log"
    log.write_text("")
    out = tmp_path / "driver-out.txt"
    out.write_text(driver_out)
    env = {
        **os.environ,
        "IP_RADAR_PYTHON": str(stub),
        "IP_RADAR_DATA_DIR": str(tmp_path / "data"),
        "T2_PY_LOG": str(log),
        "T2_DRIVER_OUT": str(out),
        "T2_SENTINEL_RC": str(sentinel_rc),
        "T2_DRIVER_RC": str(driver_rc),
    }
    env.pop("IP_RADAR_EVAL_ENV", None)
    return env, log


def _run_script(env):
    return subprocess.run(
        ["bash", "scripts/materialize_source.sh", "cand"],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=60)


def _driver_source() -> str:
    """取脚本里 DRIVER=' 到下一个单引号行之间的内联 Python。"""
    text = SCRIPT.read_text(encoding="utf-8")
    m = re.search(r"^DRIVER='\n(.*?)^'$", text, re.S | re.M)
    assert m, "DRIVER block not found in materialize_source.sh"
    return m.group(1)


def _driver_tree() -> ast.Module:
    return ast.parse(_driver_source())


def test_driver_imports_rebuild_with_keys():
    imports = {
        alias.name
        for node in ast.walk(_driver_tree())
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
        if node.module == "ipdb._strkeys"
    }
    assert "rebuild_with_keys" in imports


def test_driver_calls_rebuild_with_keys_not_src_rebuild():
    calls_rebuild_with_keys = False
    src_rebuild_calls = []
    for node in ast.walk(_driver_tree()):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id == "rebuild_with_keys":
            calls_rebuild_with_keys = True
        # 任何接收者上的 .rebuild(...) 都算(不认变量名:driver 改名后这道门不失效)
        if isinstance(func, ast.Attribute) and func.attr == "rebuild":
            src_rebuild_calls.append(node.lineno)
    assert calls_rebuild_with_keys, "driver must call rebuild_with_keys(src)"
    assert not src_rebuild_calls, \
        f"driver must not call src.rebuild() (found at lines {src_rebuild_calls})"


def test_driver_emits_key_metadata_via_keys_base():
    """#1057:驱动段 rebuild 后经 keys_base/ptr_path/count_path 打印
    filename= / has_keys= / keys_ptr= / keys_count= 四行机器可读元数据,
    shell 侧不再按源名猜文件名(ransomware_live.jsonl 等源 filename≠名)。"""
    tree = _driver_tree()
    imports = {
        (node.module, alias.name)
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    assert ("ipdb._strkeys", "keys_base") in imports
    assert ("ipdb._sources._lmdb", "ptr_path") in imports
    assert ("ipdb._sources._lmdb", "count_path") in imports
    printed = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    for prefix in ("filename=", "has_keys=", "keys_ptr=", "keys_count=", "ip_rows="):
        assert any(p.startswith(prefix) for p in printed), \
            f"driver must print {prefix!r} metadata line"


def test_materialize_script_wording_uses_current_term():
    """脚本输出面旧词拒用(#1482 评审 P2-3):旧词拒用闸只扫文档与技能面,
    不含 scripts/,这里钉住物化脚本的人话文案用现行词「带证据索引的源」,
    不再出现「带键源」。"""
    text = SCRIPT.read_text(encoding="utf-8")
    assert "带证据索引的源" in text
    assert "带键源" not in text


def test_materialize_script_bash_syntax_ok():
    r = subprocess.run(["bash", "-n", str(SCRIPT)],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr


def test_materialize_dry_run_mentions_key_ptr_check_and_runs_nothing(tmp_path):
    env, log = _setup_stub(tmp_path, "")
    r = subprocess.run(
        ["bash", "scripts/materialize_source.sh", "cand", "--dry-run"],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    blob = r.stdout + r.stderr
    assert "rebuild_with_keys" in blob
    assert "strkeys.lmdb.ptr" in blob          # 带键源指针校验的 dry-run 说明
    assert "--sentinel" in blob
    assert log.read_text() == ""               # 假解释器一次都没被调
    d = tmp_path / "data"
    assert not d.exists() or not any(d.iterdir())   # 数据目录零新增文件


def _keyed_driver_out(tmp_path):
    data = tmp_path / "data"
    ptr = data / "cand.jsonl.strkeys.lmdb.ptr"
    count = data / "cand.jsonl.strkeys.lmdb.count"
    out = (
        "source: cand category=threat raw=x\n"
        "fetched: x\n"
        "rebuild returned: 12\n"
        "filename=cand.jsonl\n"
        "has_keys=true\n"
        "ip_rows=true\n"
        f"keys_ptr={ptr}\n"
        f"keys_count={count}\n"
    )
    return out, ptr, count


def test_materialize_keyed_missing_ptr_fails_before_sentinel_with_rollback(
        tmp_path):
    out, _ptr, _count = _keyed_driver_out(tmp_path)
    env, log = _setup_stub(tmp_path, out)
    r = _run_script(env)
    assert r.returncode == 1
    assert "--sentinel" not in log.read_text()   # 指针缺失就不进哨兵
    blob = r.stdout + r.stderr
    assert "缺少有效证据索引指针" in blob
    assert "cand.jsonl.strkeys.lmdb.*" in blob   # 回滚指引按真实文件名
    assert "rm -rf" in blob
    assert blob.index("rm -rf") < blob.index("中止")   # 回滚指引先于退出


def test_materialize_keyed_corrupt_ptr_fails_closed(tmp_path):
    out, ptr, _count = _keyed_driver_out(tmp_path)
    ptr.parent.mkdir(parents=True, exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    for bad in ("", "not-an-int"):
        ptr.write_text(bad)
        env, log = _setup_stub(tmp_path, out)
        r = _run_script(env)
        assert r.returncode == 1, repr(bad)
        assert "--sentinel" not in log.read_text()
        blob = r.stdout + r.stderr
        assert "缺少有效证据索引指针" in blob
        assert "rm -rf" in blob                  # 回滚指引仍在退出前给出


def test_materialize_keyed_valid_ptr_prints_count_and_runs_sentinel(tmp_path):
    out, ptr, count = _keyed_driver_out(tmp_path)
    ptr.parent.mkdir(parents=True, exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    ptr.write_text("3")
    count.write_text("42")
    env, log = _setup_stub(tmp_path, out)
    r = _run_script(env)
    assert r.returncode == 0, r.stderr
    assert "ptr(keys)=3" in r.stdout
    assert "count(keys)=42" in r.stdout
    sent = log.read_text()
    for token in ("-m", "ipdb._eval", "--sentinel", "cand"):
        assert token in sent


def test_materialize_non_keyed_skips_ptr_assertion_and_runs_sentinel(tmp_path):
    out = (
        "source: cand category=threat raw=x\n"
        "rebuild returned: 7\n"
        "filename=plain\n"
        "has_keys=false\n"
        "keys_ptr=" + str(tmp_path / "data" / "plain.strkeys.lmdb.ptr") + "\n"
        "keys_count=" + str(tmp_path / "data" / "plain.strkeys.lmdb.count") + "\n"
    )
    env, log = _setup_stub(tmp_path, out)
    r = _run_script(env)
    assert r.returncode == 0, r.stderr
    assert "--sentinel" in log.read_text()       # 非键源照常走哨兵
    assert "缺少有效证据索引指针" not in r.stdout + r.stderr
    assert "ptr(keys)=" not in r.stdout         # 没有证据索引就不打印这一行


def test_materialize_driver_failure_keeps_partial_output_and_exits_with_its_code(
        tmp_path):
    # 驱动段(取数 + 重建)中途失败:失败前打出的进度行要照常印出来,
    # 脚本按驱动段的退出码中止,不往下跑哨兵(#1057 评审 P2-3)。
    out = (
        "source: cand category=threat raw=x\n"
        "fetched: /tmp/x.csv 1234 bytes\n"
    )
    env, log = _setup_stub(tmp_path, out, driver_rc=3)
    r = _run_script(env)
    assert r.returncode == 3
    assert "fetched: /tmp/x.csv 1234 bytes" in r.stdout
    assert "驱动段" in r.stderr and "退出码 3" in r.stderr
    assert "--sentinel" not in log.read_text()


def test_materialize_keyed_sentinel_fail_prints_rollback_with_real_filename(
        tmp_path):
    out, ptr, count = _keyed_driver_out(tmp_path)
    ptr.parent.mkdir(parents=True, exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    ptr.write_text("3")
    count.write_text("42")
    env, log = _setup_stub(tmp_path, out, sentinel_rc=1)
    r = _run_script(env)
    assert r.returncode == 1
    blob = r.stdout + r.stderr
    assert "哨兵未过" in blob
    assert "cand.jsonl.strkeys.lmdb.*" in blob   # rm -rf 行指向真实文件名


def test_materialize_rollback_lists_strkeys_family():
    """#990 钉住: 回滚 rm -rf 与 find 列举两处都含 .strkeys.lmdb.* 键库族
    (#1086 / a7a70d5a 已修, 此处钉住防回退)。"""
    blob = SCRIPT.read_text(encoding="utf-8")
    assert '"$DATA_DIR/$FNAME".strkeys.lmdb.*' in blob       # rm -rf 行
    assert '-name "$FNAME.strkeys.lmdb.*"' in blob            # find 列举行


def test_materialize_sentinel_output_reaches_script_stdout(tmp_path):
    """#1868 P1-1:哨兵段输出(20/20 报告 / 失败原因)不许被量具外壳吞掉 ——
    桩在哨兵分支打的标记必须出现在脚本 stdout 里(真实链路上是
    mem_ticket 不传 --stdout-file 时继承调用方 stdout)。"""
    out, ptr, count = _keyed_driver_out(tmp_path)
    ptr.parent.mkdir(parents=True, exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    ptr.write_text("3")
    count.write_text("42")
    env, log = _setup_stub(tmp_path, out, sentinel_rc=1)
    r = _run_script(env)
    assert r.returncode == 1
    assert "T2-SENTINEL-MARKER 20/20 sentinel report" in r.stdout


def test_materialize_driver_over_budget_exit_4_mentions_child_rc(tmp_path):
    """#1868 P2-3:rc=4 的 FAIL 行带 child_rc(下载失败别读成内存超预算);
    小票不存在(桩不写)时降级为 -。"""
    out, ptr, count = _keyed_driver_out(tmp_path)
    ptr.parent.mkdir(parents=True, exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    ptr.write_text("3")
    count.write_text("42")
    env, log = _setup_stub(tmp_path, out, driver_rc=4)
    r = _run_script(env)
    assert r.returncode == 4
    assert "超预算" in r.stderr
    assert "child_rc=-" in r.stderr
    assert "--sentinel" not in log.read_text()


def test_materialize_driver_unmeasured_exit_5_fails_closed(tmp_path):
    """#1868 P2-7:驱动段量不到(rc=5)在物化脚本级也有专门分支:拒绝生效、
    不进哨兵,FAIL 行带 child_rc 与新判据措辞(非 shell 进程未被读到)。"""
    out, ptr, count = _keyed_driver_out(tmp_path)
    ptr.parent.mkdir(parents=True, exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    ptr.write_text("3")
    count.write_text("42")
    env, log = _setup_stub(tmp_path, out, driver_rc=5)
    r = _run_script(env)
    assert r.returncode == 5
    blob = r.stderr
    assert "量不到" in blob
    assert "非 shell 进程未被读到" in blob
    assert "child_rc=-" in blob
    assert "--sentinel" not in log.read_text()


def test_materialize_rc1_without_ticket_mentions_gauge_self_failure(tmp_path):
    """#1868 P2-7:rc=1 且小票不存在时,FAIL 行要说明「也可能是量具自身
    失败(env 非整数/参数错/traceback)」,不再一律标成驱动段失败。"""
    out, ptr, count = _keyed_driver_out(tmp_path)
    ptr.parent.mkdir(parents=True, exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    ptr.write_text("3")
    count.write_text("42")
    env, log = _setup_stub(tmp_path, out, driver_rc=1)
    r = _run_script(env)
    assert r.returncode == 1
    assert "量具自身失败" in r.stderr


def test_materialize_budget_line_labels_passthrough_tier(tmp_path):
    """#1868 P2-6:预算行标签写明是源属性透传档,生效值按解析链,别把
    透传值当判线值(phishdestroy 透传 500、实际生效的是清单值 1344 这类误读)。"""
    out, ptr, count = _keyed_driver_out(tmp_path)
    ptr.parent.mkdir(parents=True, exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    ptr.write_text("3")
    count.write_text("42")
    env, log = _setup_stub(tmp_path, out)
    r = _run_script(env)
    assert r.returncode == 0
    assert "源属性透传=500MB" in r.stdout
    assert "生效值按 env > LIMITS > 透传解析" in r.stdout


# 真量具桩(#1868 第五轮 P1-C):mem_ticket.py 的调用委托给真解释器跑
# 真量具(缺省自适应采样周期,不设 IP_RADAR_MEM_TICKET_INTERVAL_S);
# 被测命令(驱动段 -c / 哨兵 -m ipdb._eval)按 T2_STUB_SLEEP_S 睡满再退,
# 模拟小源的短重建面。判据按进程身份判(comm 非 shell 即算),
# 短命工作进程被读到 ≥1 次即量到。
_REAL_GAUGE_STUB = r"""#!/usr/bin/env bash
case "$*" in
  *mem_ticket.py*) exec python3 "$@";;
esac
case "$*" in
  *mem_budget_mb*) echo 500; exit 0;;  # 预算预读(-c)恒 500
  *--sentinel*) sleep "${T2_STUB_SLEEP_S:-0.3}"; echo "T2-SENTINEL-MARKER 20/20 sentinel report"; exit "${T2_SENTINEL_RC:-0}";;
esac
sleep "${T2_STUB_SLEEP_S:-0.3}"
cat "$T2_DRIVER_OUT"
exit "${T2_DRIVER_RC:-0}"
"""


def _setup_real_gauge_stub(tmp_path, driver_out):
    """同 _setup_stub,但解释器桩 = 真量具委托桩;并确保缺省周期(env 不设)。"""
    stub = tmp_path / "real-gauge-python.sh"
    stub.write_text(_REAL_GAUGE_STUB)
    stub.chmod(0o755)
    log = tmp_path / "pycalls.log"
    log.write_text("")
    out = tmp_path / "driver-out.txt"
    out.write_text(driver_out)
    env = {
        **os.environ,
        "IP_RADAR_PYTHON": str(stub),
        "IP_RADAR_DATA_DIR": str(tmp_path / "data"),
        "T2_PY_LOG": str(log),
        "T2_DRIVER_OUT": str(out),
        "T2_SENTINEL_RC": "0",
        "T2_DRIVER_RC": "0",
        "T2_STUB_SLEEP_S": "0.3",
    }
    env.pop("IP_RADAR_EVAL_ENV", None)
    env.pop("IP_RADAR_MEM_TICKET_INTERVAL_S", None)   # 缺省自适应周期
    return env, log


def test_materialize_real_gauge_default_interval_fast_command_passes(tmp_path):
    """#1868 第五轮 P1-C:真量具 + 缺省自适应周期(头 2 秒 0.1s 密采)下,
    0.3s 的快命令经物化脚本驱动段与哨兵段都量得到 → rc=0。判据 = 非 shell
    进程被读到 ≥1 次(时长不进判据),不再凑采样轮数。"""
    out = (
        "source: cand category=threat raw=x\n"
        "rebuild returned: 7\n"
        "filename=plain\n"
        "has_keys=false\n"
        "keys_ptr=" + str(tmp_path / "data" / "plain.strkeys.lmdb.ptr") + "\n"
        "keys_count=" + str(tmp_path / "data" / "plain.strkeys.lmdb.count") + "\n"
    )
    env, _log = _setup_real_gauge_stub(tmp_path, out)
    r = _run_script(env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "[mem_ticket]" in r.stdout   # 两段真量具的摘要行进了脚本 stdout


# ── #1859 票 C:键级重合(只报数)排进声明流程 ──


def _overlap_invocations(log):
    """从桩调用日志取 1b 探针的实参序列:桩逐行记 $@,-m 起头为一条调用,
    下一条调用以 -m / -c / mem_ticket.py 路径起头。"""
    calls, cur = [], None
    for line in log.read_text().splitlines():
        if cur is None and line == "-m":
            cur = [line]
        elif cur is not None:
            if line in ("-m", "-c") or line.endswith("mem_ticket.py"):
                calls.append(cur)
                cur = [line] if line == "-m" else None
            else:
                cur.append(line)
    if cur is not None:
        calls.append(cur)
    return [c for c in calls if "--keyed-overlap" in c]


def test_materialize_keyed_overlap_arg_order(tmp_path):
    """T-#1914:探针实参顺序必须是 --keyed-overlap <文件> --self-source <源名>。
    --keyed-overlap 自己要紧跟 FEED_FILE(cli_config.py 的 argparse 定义);
    旧顺序 --keyed-overlap --self-source <源名> <文件> 真跑必报
    "error: argument --keyed-overlap: expected one argument"(#1859 C.2
    演练断在 1b/3 的实证),桩测试只盖「调了这条命令」盖不住顺序,故对
    整条命令行逐词断言把错误顺序当红例钉住。两处 echo 提示行(dry-run
    提示与 1b 回显;实跑行不在其列)是给人照抄的命令,对脚本源码按整段
    子串钉,并要求命中数恰为 2(review-1915 P1:只比两个旗标先后对旧顺序
    同样成立,盖不住「文件夹在两个旗标之间」)。"""
    out, ptr, count = _keyed_driver_out(tmp_path)
    ptr.parent.mkdir(parents=True, exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    ptr.write_text("3")
    count.write_text("42")
    env, log = _setup_stub(tmp_path, out)
    r = _run_script(env)
    assert r.returncode == 0, r.stderr
    invocations = _overlap_invocations(log)
    assert len(invocations) == 1, log.read_text()
    probe = invocations[0]
    assert probe[:3] == ["-m", "ipdb._eval", "--keyed-overlap"]
    feed = str(tmp_path / "data" / "cand.jsonl")
    assert probe[3] == feed
    assert probe[4:6] == ["--self-source", "cand"]
    # 两处 echo 提示行(dry-run 提示、1b 回显)与实跑同序:整段子串钉,命中数恰为 2;
    # 只看 echo 起头的行,注释里引用的旧顺序不算(review-1915 P1)。
    text = SCRIPT.read_text(encoding="utf-8")
    needle = "--keyed-overlap $DATA_DIR/$FNAME --self-source $SOURCE"
    hits = [
        line
        for line in text.splitlines()
        if line.lstrip().startswith("echo")
        and "--keyed-overlap" in line
        and "--self-source" in line
    ]
    assert len(hits) == 2, hits
    for line in hits:
        assert needle in line, line


def test_materialize_keyed_runs_keyed_overlap_probe(tmp_path):
    """T-C1:has_keys=true 且指针校验过 → 1b 步真跑 --keyed-overlap。"""
    out, ptr, count = _keyed_driver_out(tmp_path)
    ptr.parent.mkdir(parents=True, exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    ptr.write_text("3")
    count.write_text("42")
    env, log = _setup_stub(tmp_path, out)
    r = _run_script(env)
    assert r.returncode == 0, r.stderr
    assert "1b/3" in r.stdout
    assert "--keyed-overlap" in log.read_text()


def test_materialize_non_keyed_skips_keyed_overlap_probe(tmp_path):
    """T-C2:has_keys=false → 不跑键级重合探针。"""
    out = (
        "source: cand category=threat raw=x\n"
        "rebuild returned: 7\n"
        "filename=plain\n"
        "has_keys=false\n"
        "keys_ptr=" + str(tmp_path / "data" / "plain.strkeys.lmdb.ptr") + "\n"
        "keys_count=" + str(tmp_path / "data" / "plain.strkeys.lmdb.count") + "\n"
    )
    env, log = _setup_stub(tmp_path, out)
    r = _run_script(env)
    assert r.returncode == 0, r.stderr
    assert "--keyed-overlap" not in log.read_text()


def test_materialize_overlap_probe_fail_stops_before_sentinel_with_rollback(
        tmp_path):
    """T-C3:探针退出码不是 0 = 没出数,fail-closed:跳过哨兵、按真实时序
    FAIL 行 → 回滚指引 → 中止 → 按探针 rc 退出(回滚指引与中止同在
    stdout,先后序用 stdout 内 index 比,#1057 同款)。"""
    out, ptr, count = _keyed_driver_out(tmp_path)
    ptr.parent.mkdir(parents=True, exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    ptr.write_text("3")
    count.write_text("42")
    env, log = _setup_stub(tmp_path, out)
    env["T2_OVERLAP_RC"] = "2"
    r = _run_script(env)
    assert r.returncode == 2
    assert "--sentinel" not in log.read_text()   # 探针没出数就不进哨兵
    blob = r.stdout + r.stderr
    assert "键级重合没出数" in r.stderr
    assert "rc=2 = 对照闸没过(含源池证据索引缺失)或候选文件认不出键 / 读不到" in blob
    assert "rm -rf" in blob                       # 回滚指引仍在退出前给出
    assert r.stdout.index("rm -rf") < r.stdout.index("中止")


def test_materialize_keyed_missing_ptr_skips_overlap_probe(tmp_path):
    """T-C4:证据索引指针缺失 → 1b 不跑(与哨兵同条件)。"""
    out, _ptr, _count = _keyed_driver_out(tmp_path)
    env, log = _setup_stub(tmp_path, out)
    r = _run_script(env)
    assert r.returncode == 1
    assert "--keyed-overlap" not in log.read_text()


def test_materialize_dry_run_mentions_overlap_step_and_runs_nothing(tmp_path):
    """T-C5:dry-run 打印 1b 步命令,假解释器一次都没被调。"""
    out, _ptr, _count = _keyed_driver_out(tmp_path)
    env, log = _setup_stub(tmp_path, out)
    r = subprocess.run(
        ["bash", "scripts/materialize_source.sh", "cand", "--dry-run"],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "1b/3" in r.stdout + r.stderr
    assert "--keyed-overlap" in r.stdout + r.stderr
    assert log.read_text() == ""


def test_materialize_no_ip_rows_hint_mentions_admission_gate_limit(tmp_path):
    """T-C6:ip_rows=false 的源在 3/3 提示写明 IP 接入关评不了、键级重合
    读数由人裁。"""
    out = (
        "source: cand category=threat raw=x\n"
        "rebuild returned: 12\n"
        "filename=cand.jsonl\n"
        "has_keys=true\n"
        "ip_rows=false\n"
        "keys_ptr=" + str(tmp_path / "data" / "cand.jsonl.strkeys.lmdb.ptr") + "\n"
        "keys_count=" + str(tmp_path / "data" / "cand.jsonl.strkeys.lmdb.count") + "\n"
    )
    ptr = tmp_path / "data" / "cand.jsonl.strkeys.lmdb.ptr"
    ptr.parent.mkdir(parents=True, exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    ptr.write_text("3")
    env, _log = _setup_stub(tmp_path, out)
    r = _run_script(env)
    assert r.returncode == 0, r.stderr
    assert "IP 接入关评不了" in r.stdout
    assert "键级重合读数见 1b" in r.stdout


def test_materialize_stale_driver_out_not_replayed(tmp_path):
    """#1868 P2-11:上一轮残留的 driver.out 不许当本轮证据打印(起跑前删)。"""
    out, ptr, count = _keyed_driver_out(tmp_path)
    ptr.parent.mkdir(parents=True, exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    ptr.write_text("3")
    count.write_text("42")
    env, log = _setup_stub(tmp_path, out, driver_rc=3)
    tickets = tmp_path / "data" / "mem-tickets"
    tickets.mkdir(parents=True, exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    (tickets / "driver.out").write_text("STALE-1868-OUTPUT\n")
    r = _run_script(env)
    assert "STALE-1868-OUTPUT" not in r.stdout + r.stderr
