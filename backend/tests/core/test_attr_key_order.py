"""#1316 跨进程内容漂移:attributes 键插入序随 PYTHONHASHSEED 变。

根因 = Registry.ingest 资产槽收集循环按 ASSET_SLOTS(frozenset)迭代,
集合迭代序取决于字符串哈希 → 同一条记录带多个资产槽时,键插入序随
进程种子漂。本测试钉住键序 = 固定顺序:每条记录内部按键名字典序,
多条记录按源表顺序拼接;同一数据在任何哈希种子下顺序相同。fixture
用单条记录带全部八个资产槽(单记录内序 = 字典序),事实包
docs/reports/2026-12-18-1316-drift/facts-1316.md。
"""
from ipdb._evidence import ASSET_SLOTS
from ipdb._merge import FactualVoting, RangeSpecificity
from ipdb._types import SourceHealth


class _AllSlotsFixture:
    """单条记录带全部 ASSET_SLOTS 的假源:ingest 一次循环就要决定
    attributes 全部键的插入序(每源单槽的记录序由源列表决定,与本票
    无关,测不出集合迭代序)。"""

    name = "all_slots"
    fields = tuple(sorted(ASSET_SLOTS))

    def query(self, ip):
        d = {k: f"v-{k}" for k in ASSET_SLOTS}
        d["_ip"] = ip
        return d

    def health(self):
        return SourceHealth(name=self.name, loaded=True, record_count=1,
                            last_updated=None, is_stale=False)


def test_attributes_keys_in_fixed_order(tmp_path):
    import ipdb._registry as reg

    reg.install_sources([_AllSlotsFixture()])
    reg.swap_strategies({
        "country_code": FactualVoting(default="N/A"),
        "city": FactualVoting(default="N/A"),
        "asn": FactualVoting(default=0),
        "as_name": FactualVoting(default="N/A"),
        "ip_range": RangeSpecificity(),
    })

    r = reg.lookup("1.2.3.4")
    # 单记录八槽同命中:单记录内键序必须恰为字典序(修前 =
    # frozenset 迭代序,随 PYTHONHASHSEED 漂)。
    assert list(r.attributes) == sorted(ASSET_SLOTS)
