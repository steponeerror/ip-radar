"""_jsonl.has_row 共享探针(#1281):netapi 与 netapi_domains 的下载守卫
用同一份「扫到首条可解析 JSON dict 行就过」的循环骨架;这里钉骨架本身
的判据(坏行跳过、全不匹配 False、空串 False、匹配行之后的坏行不影响)。"""

from ipdb._sources._jsonl import has_row


def _ip_v4(row):
    return str(row.get("ip") or "").startswith("10.")


def test_bad_rows_before_first_match_are_skipped():
    text = "\n".join([
        "",                                  # 空行
        "not json at all",                   # json.loads ValueError
        "null",                              # JSON 但不是 dict
        '["a", "b"]',                        # 同上,列表
        '{"ip": "10.0.0.1"}',                # 首个匹配行
    ]) + "\n"
    assert has_row(text.splitlines(), _ip_v4) is True


def test_no_matching_row_returns_false():
    text = '{"ip": "192.168.0.1"}\n{"other": 1}\n'
    assert has_row(text.splitlines(), _ip_v4) is False


def test_empty_text_returns_false():
    assert has_row([], _ip_v4) is False
    assert has_row(["", ""], _ip_v4) is False


def test_bad_rows_after_first_match_do_not_matter():
    text = '{"ip": "10.0.0.1"}\ngarbage line\n'
    assert has_row(text.splitlines(), _ip_v4) is True
