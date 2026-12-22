"""scripts/mem_pool_survey.py 单测(#1864 全池普查;#1868 第五轮 P1-E 起)。

钉什么:
- copy_raw 目录型源必须拷到 `dst_dir / src.name / rel`(保留目录名一层):
  摊平到数据目录根会让 `Source.rebuild()` 看到 `self._path` 不存在直接
  返回 0 行(rir_org / jp_mobile_carriers 兜底段两次「OK 0」的真因,
  #1868 第五轮 P1-E)——不是数据面守卫。文件型照旧平拷。
- rebuild_rows_of:重建行数优先取 `OK <n>`,全路径物化日志没有 OK 行时
  取 `rebuild returned: N`(#1868 第五轮 P2-2,全路径行的重建列不再恒为 -)。

跑法(与 CI repo_gates 同款,cwd=backend):
    python -m pytest ../scripts/test_mem_pool_survey.py -q
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "mem_pool_survey.py"

_spec = importlib.util.spec_from_file_location("mem_pool_survey", SCRIPT)
mem_pool_survey = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mem_pool_survey)


def test_copy_raw_file_source_lands_at_root(tmp_path):
    """文件型源:平拷到数据目录根(行为不变)。"""
    raw = tmp_path / "raw" / "plain.jsonl"
    raw.parent.mkdir(parents=True)
    raw.write_text("hello\n")
    dst = tmp_path / "data"
    dst.mkdir()
    n = mem_pool_survey.copy_raw(raw, dst)
    assert (dst / "plain.jsonl").read_text() == "hello\n"
    assert n == len("hello\n")


def test_copy_raw_dir_source_keeps_dir_level(tmp_path):
    """目录型源(#1868 第五轮 P1-E):必须拷到 `dst_dir / 目录名 / rel`,
    不能摊平到数据目录根——否则 Source.rebuild() 判 `self._path` 不存在
    直接返回 0 行,rir_org 兜底段两次「OK 0」就是这么来的。"""
    raw = tmp_path / "raw" / "rir_org"
    sub = raw / "delegated"
    sub.mkdir(parents=True)
    (raw / "ris.txt").write_text("top\n")
    (sub / "apl.txt").write_text("nested\n")
    (raw / "epoch.lmdb").write_text("derived\n")     # 派生产物应跳过
    (raw / "rir_org.strkeys").write_text("derived\n")
    dst = tmp_path / "data"
    dst.mkdir()
    n = mem_pool_survey.copy_raw(raw, dst)
    # 保留目录名一层
    assert (dst / "rir_org" / "ris.txt").read_text() == "top\n"
    assert (dst / "rir_org" / "delegated" / "apl.txt").read_text() == "nested\n"
    # 不摊平到根
    assert not (dst / "ris.txt").exists()
    assert not (dst / "delegated").exists()
    # 派生产物跳过
    assert not (dst / "rir_org" / "epoch.lmdb").exists()
    assert not (dst / "rir_org" / "rir_org.strkeys").exists()
    assert n == len("top\n") + len("nested\n")


def test_rebuild_rows_of_prefers_ok_line(tmp_path):
    """有 `OK <n>` 行(重建段日志)取尾行。"""
    log = tmp_path / "x.rebuild.log"
    log.write_text("start\nOK 108\n")
    assert mem_pool_survey.rebuild_rows_of(log) == 108
    log.write_text("OK 5\nOK 0\n")
    assert mem_pool_survey.rebuild_rows_of(log) == 0


def test_rebuild_rows_of_falls_back_to_rebuild_returned(tmp_path):
    """全路径物化日志没有 OK 行时取 `rebuild returned: N`
    (#1868 第五轮 P2-2,全路径行的重建列不再恒为 -)。"""
    log = tmp_path / "x.materialize.log"
    log.write_text("rebuild returned: 12345 (语义随基类而异)\n")
    assert mem_pool_survey.rebuild_rows_of(log) == 12345
    log.write_text("no marker here\n")
    assert mem_pool_survey.rebuild_rows_of(log) is None


def test_sampled_ok_new_criterion():
    """有效读数判据(#1868 第五轮):子进程被读到 ≥1 次即算(proc_samples
    ≥ 1),0 行仍不算;旧记录退回 elapsed ≥1s。"""
    assert mem_pool_survey.sampled_ok({"proc_samples": 1, "rebuild_rows": 3})
    assert not mem_pool_survey.sampled_ok({"proc_samples": 0, "rebuild_rows": 3})
    assert not mem_pool_survey.sampled_ok({"proc_samples": 5, "rebuild_rows": 0})
    assert not mem_pool_survey.sampled_ok({"proc_samples": 0})
    # 第六轮 P2-3:重建命令自身失败(守卫拒 rc=1)不算有效读数
    assert not mem_pool_survey.sampled_ok({"proc_samples": 4, "rebuild_rows": None, "child_rc": 1})
    assert mem_pool_survey.sampled_ok({"proc_samples": 4, "rebuild_rows": 3, "child_rc": 0})
    assert mem_pool_survey.sampled_ok({"proc_samples": 1, "rebuild_rows": 3, "child_rc": None})
    assert mem_pool_survey.sampled_ok({"elapsed_s": 1.5})
    assert not mem_pool_survey.sampled_ok({"elapsed_s": 0.3})
