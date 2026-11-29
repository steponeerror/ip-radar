# backend/scripts/keyset_reader.py
"""转发壳(#569 PR-2):实现搬进包内 ipdb/_eval/keyset_full.py
(audit.py 在 ipdb 包里,包内往 sys.path 塞 scripts 目录不好看——
设计稿 §4.4)。PR-1 的两个消费方(keyset_snapshot.py 的
`from keyset_reader import unit_class`、本目录读取测试)零改动。

注意:经本壳导入会连带执行 ipdb 包导入(重;keyset_snapshot.py 在
collect() 里设好 IP_RADAR_DATA_DIR 之后才 import 本壳,与它自己的
惰性导入引擎同序,路径解析不受影响)。纯读取场景直接 import
ipdb._eval.keyset_full 更轻。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ipdb._eval.keyset_full import (  # noqa: F401,E402
    iter_shared_units,
    iter_units,
    list_sources,
    load_keyset,
    load_keyset_pairs,
    load_meta,
    merge_keysets,
    pair_prefilter_ok,
    unit_class,
)
