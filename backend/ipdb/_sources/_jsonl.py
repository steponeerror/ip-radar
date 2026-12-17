"""JSONL 活性探针共享件(#1281;netapi 与 netapi_domains 的下载守卫用)。

``has_row`` 按 ``\\n`` 逐行扫,判据与两源旧手写探针逐条相同:空行跳过,
``json.loads`` 抛 ``ValueError`` 跳过,不是 dict 跳过,遇到第一个
``pred(row)`` 为真的行就返回 True,扫完返回 False。

实现取舍(docstring 即约束):
- 不先 ``text.splitlines()``:netapi_domains 的正文约 39 MiB,切成列表
  峰值从约 79 MiB 涨到约 131 MiB;逐行扫只留单行。
- 按 ``\\n`` 切行就够:本地原始文件里 ``\\r`` 为 0 个(实测);与旧实现
  逐行读文件的结果相同。
"""
import json


def has_row(text: str, pred) -> bool:
    """扫到第一条 ``pred(row)`` 为真的 JSON dict 行就过;一条没有 = False。"""
    pos = 0
    size = len(text)
    while pos <= size:
        nl = text.find("\n", pos)
        line = text[pos:] if nl == -1 else text[pos:nl]
        pos = size + 1 if nl == -1 else nl + 1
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
