"""JSONL 活性探针共享件(#1281;netapi 与 netapi_domains 的下载守卫用)。

``has_row`` 逐行扫调用方给的行序列(#1865 第③步 A3 起,行由
``FileLines`` 分块读、按 ``splitlines`` 边界切出),判据与两源旧手写
探针逐条相同:空行跳过,``json.loads`` 抛 ``ValueError`` 跳过,不是
dict 跳过,遇到第一个 ``pred(row)`` 为真的行就返回 True,扫完返回
False。惰性:扫到即停,不物化全量行。
"""
import json


def has_row(lines, pred) -> bool:
    """扫到第一条 ``pred(row)`` 为真的 JSON dict 行就过;一条没有 = False。"""
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        if pred(row):
            return True
    return False
