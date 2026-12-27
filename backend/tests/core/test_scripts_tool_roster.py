"""backend/scripts/ 工具的测试归属名册(#2115)。

这张表管不到什么:它只保证「每个工具都有人认领、认领的文件还认得它」,
不保证归属测试的断言有没有判别力——那靠评审和变异核对。
值是字符串 = 「登记为无测试」的显式记录(非空理由);当前起点没有这种条目。
表只有这一份(README 只放一行指路):解析 markdown 表要约 10 行解析器,
格式一漂就红,机器直读 Python 字典更稳。
"""
from pathlib import Path
import re

BACKEND = Path(__file__).resolve().parents[2]

# 键 = backend/scripts/*.py 的文件名(不带 .py);值 = 归属测试文件列表
# (相对 backend/),或非空字符串 = 登记为无测试的理由。
ROSTER = {
    "bench_lookup": ["tests/core/test_bench_lookup.py"],
    "plens_audit": ["tests/sources/test_plens_audit.py"],
    "smoke_evidence": ["tests/core/test_smoke_evidence.py"],
    "freshness_replay": ["tests/core/test_freshness_replay_tool.py"],
    "key_replay": [
        "tests/core/test_key_replay_switch.py",
        "tests/core/test_key_replay_snapshot_write.py",
        "tests/core/test_key_replay_disk.py",
        "tests/core/test_key_replay_value_diff.py",
        "tests/core/test_key_replay_stream_compare.py",
    ],
    "keyset_reader": ["tests/eval/test_eval_keyset_reader.py"],
    "convert_e0_key_verdicts": ["tests/eval/test_e0_key_verdicts_conversion.py"],
    "scan_equiv_check": ["tests/lookup/test_scan_units.py"],
    "keyset_snapshot": ["tests/lookup/test_scan_units.py"],
    "bench_scan": ["tests/lookup/test_scan_units.py"],        # #2115 新加的冒烟
    "bench_serializer": ["tests/lookup/test_scan_units.py"],  # #2115 新加的冒烟
}

def _loads_tool(owner_text: str, tool: str) -> bool:
    """归属文件是否「直接载入了工具」:正文里有 "工具名.py" 这个路径
    字面量,或有 from 工具名 / import 工具名。key_replay 的 5 个归属文件
    里有 3 个是从 test_key_replay_value_diff 拿现成夹具的,正文既没有路径
    字面量也没有 import——所以判据是「至少一个归属文件直接载入」,不是
    「每一个」。"""
    return (f'"{tool}.py"' in owner_text
            or re.search(rf"^\s*from\s+{tool}\b", owner_text, re.M) is not None
            or re.search(rf"^\s*import\s+{tool}\b", owner_text, re.M) is not None)


def test_every_script_tool_is_registered():
    """backend/scripts/ 的每个工具都登记了:新工具落地没登记、工具删了
    名册没跟上,都红。"""
    actual = {p.stem for p in (BACKEND / "scripts").glob("*.py")}
    assert actual == set(ROSTER), (
        f"名册与 backend/scripts/ 不一致;差集: "
        f"未登记 {sorted(actual - set(ROSTER))} / "
        f"登记了但不存在 {sorted(set(ROSTER) - actual)}")


def test_registered_owner_files_exist_and_load_the_tool():
    """每个归属文件存在、正文里以整词提到工具名,并且至少有一个归属文件
    直接载入了工具(路径字面量或 from/import)。「只把工具名列进名单、
    并不载入」的文件过不了这条,不能冒充归属。登记为无测试的字符串
    条目不归这条管(没有归属文件),由理由那条用例管。"""
    for tool, owners in ROSTER.items():
        if isinstance(owners, str):
            continue  # 「登记为无测试」:没有归属文件可查,理由非空由下一条用例守
        assert owners, f"{tool}: 归属名单为空"
        texts = []
        for rel in owners:
            path = BACKEND / rel
            assert path.exists(), f"{tool}: 归属测试文件不存在: {rel}"
            text = path.read_text(encoding="utf-8")
            texts.append(text)
            assert re.search(rf"\b{tool}\b", text), (
                f"{tool}: 归属文件 {rel} 正文里没有整词提到工具名")
        assert any(_loads_tool(t, tool) for t in texts), (
            f"{tool}: 没有任何一个归属文件直接载入了工具"
            f"(既无 \"{tool}.py\" 路径字面量,也无 from/import)")


def test_untested_tools_carry_a_reason():
    """登记为无测试的条目,理由去掉空白后必须非空。"""
    for tool, owners in ROSTER.items():
        if isinstance(owners, str):
            assert owners.strip(), f"{tool}: 登记为无测试但理由是空的"
