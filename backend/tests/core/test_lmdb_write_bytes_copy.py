"""写库循环攒批时的载荷缓冲钉(#1981)。

两条腿:

- 单元级(参数化三条路径):量「写库循环每攒一行在 tracemalloc 账上留下
  多少字节」。orjson 3.11.9 的输出对象背后挂着约 1 KB 的缓冲,输出越长挂得
  越多(读数与量法:docs 仓 reports/2026-12-24-batch-1978/design-1981.md
  §1.1);写库循环每族攒 BATCH_SIZE = 100_000 行才 flush,一批就是 107 MB
  ——rir_org 全路径 K3′ 基线(改前)两个口径:508.7(事实包读数)、
  503.8(设计稿第二次基线),写库段涨的 220 MB 主要是它。改前每行账面
  1,224 / 1,224 / 2,282 B(本 PR 实跑红样),改成序列化后拷一份等长 bytes
  之后实测 264 / 255 / 395 B(读账面在存批之前,纯载荷账面;初版探针
  把自身批列表的 8 B/行也算了进去,量到 272 / 263 / 403),阈值 < 600 B。
- 名册级:枚举注册名册里的全部源(再对 Source 具体子类做一次
  __subclasses__ 递归交叉核对,2026-12-24 review-1944 P0 的教训:动共用
  基座必须枚举全部走到改动点的子类),每个源拿「按它声明的 fields 合成的
  样例行」过一遍共用写库循环,断言攒进批列表的载荷字节与旧写法
  (orjson.dumps 原样)逐字节相同、且 type 是 bytes。

只用公开名字(rebuild_lmdb / rebuild_dual_family 的 write_mode 参数、
open_env_read),不 patch 任何带下划线开头的名字
(scripts/check_patch_baseline.py 的总数不升)。
"""
import importlib
import tracemalloc
from pathlib import Path

import orjson
import pytest

lmdb = pytest.importorskip("lmdb")

ROWS = 20_000


class _Probe:
    """假的写法适配器:第一次 put_batch 时读 tracemalloc 账面 ÷ 批行数。
    攒批发生在写库循环里、适配器拿到批之前,所以量到的就是「每攒一行留下
    多少」,和适配器怎么写无关;读账面在把批存进 self.batches 之前,
    探针自己的批列表拷贝不计入读数。"""

    def __init__(self):
        self.per_row = None
        self.batches = []

    def open(self, staging, map_size, intern_payloads):
        return lmdb.open(str(staging), map_size=map_size, subdir=True), None, None

    def put_batch(self, txn, batch, pidx_db, pay_db, next_id, *,
                  sorted_input=False, ip_version=4):
        if self.per_row is None:
            cur, _peak = tracemalloc.get_traced_memory()
            self.per_row = cur / len(batch)
        self.batches.append(list(batch))
        return next_id

    def sync(self, env):
        pass

    def count_keys(self, env, intern_payloads):
        return sum(len(b) for b in self.batches)

    def seal(self, staging, target, stage=None, *, rewrite=None):
        # 与真实收尾同构:暂存目录改名成纪元目录,让提交段旁表落得进去。
        import os
        os.rename(staging, target)

    def abort(self, env, staging):
        pass


def _rows(with_net, n=ROWS):
    """rir_org 形状的载荷;with_net = True 时带可推导字段 _net(ipinfo_lite 形状)。"""
    out = []
    for i in range(n):
        cidr = f"10.{i >> 8 & 255}.{i & 255}.0/24"
        ev = {"verdict": "", "org_name": f"ORG-{i}-RIPE",
              "extra": {"registry": "ripe"}}
        if with_net:
            ev["_net"] = cidr
        out.append((cidr, [ev]))
    return out


@pytest.mark.parametrize("path", ["single", "dual", "dual_derivable"])
def test_batch_payloads_do_not_pin_orjson_buffer(tmp_path, monkeypatch, path):
    """攒一批时,tracemalloc 账上平均每行不超过 600 字节;同时逐行断言
    攒进批列表的载荷字节与旧写法(orjson.dumps 原样)逐字节相同。

    三条路径把 _lmdb.py 里「结果会攒进批列表」的 5 处序列化调用全覆盖:
    single = rebuild_lmdb 单族循环(1 处);dual = rebuild_dual_family 一遍分流
    (rir_org 走的,1 处);dual_derivable = 同上带 derivable_fields(走
    _strip_derivable,3 处)。字节断言:dual 断 payload == dumps(原样);
    dual_derivable 断 full == dumps(原样)且 payload == dumps(剥掉
    _net 置 None 后的 dict)——即 _strip_derivable 的三件产物都还是
    「等价于原样的 bytes」。"""
    from ipdb._sources._lmdb import rebuild_dual_family, rebuild_lmdb
    import ipdb._sources._lmdb as _lmdb

    recs = _rows(with_net=(path == "dual_derivable"))
    probe = _Probe()
    monkeypatch.setattr(_lmdb, "open_env_read", lambda path: None)
    tracemalloc.start(1)
    try:
        if path == "single":
            rebuild_lmdb(recs, tmp_path / "t.lmdb",
                         lambda env, disjoint: None,
                         write_mode=probe, map_size=2 ** 20, intern_payloads=False)
        else:
            kw = {"derivable_fields": ("_net",)} if path == "dual_derivable" else {}
            rebuild_dual_family(
                recs, tmp_path / "t4.lmdb", tmp_path / "t6.lmdb",
                on_commit4=lambda e, d: None, on_commit6=lambda e, d: None,
                intern_payloads=False, write_mode=probe, **kw)
    finally:
        tracemalloc.stop()
    assert probe.per_row is not None, f"[{path}] 没攒到批"
    assert probe.per_row < 600, f"[{path}] 每行 {probe.per_row:.0f} B"
    expected = {}                    # 键 → (原样 ev, 剥 _net 置 None 后的 dict)
    for cidr, evs in recs:
        expected[_key_of(cidr)] = (
            evs[0],
            {k: (None if k == "_net" else v) for k, v in evs[0].items()},
        )
    for batch in probe.batches:
        for k, _end, payload, _tail, full in batch:
            ev, stripped = expected[k]
            if path == "dual_derivable":
                assert full == orjson.dumps([ev]), (
                    f"[{path}] 未剥载荷字节与 orjson.dumps 原样不同")
                assert payload == orjson.dumps([stripped]), (
                    f"[{path}] 剥后载荷字节与 dumps(剥 _net 置 None)不同")
            else:
                assert full is None, f"[{path}] 不该有未剥载荷"
                assert payload == orjson.dumps([ev]), (
                    f"[{path}] 载荷字节与 orjson.dumps 原样不同")


# ---------------------------------------------------------------------------
# 名册级:全部经 rebuild_lmdb / rebuild_dual_family 写库的源


def _source_classes():
    """Source 具体子类的递归枚举(2026-12-24 review-1944 P0 的做法)。"""
    from ipdb._source_base import Source
    seen, out = set(), []
    stack = list(Source.__subclasses__())
    while stack:
        cls = stack.pop()
        if cls in seen:
            continue
        seen.add(cls)
        stack.extend(cls.__subclasses__())
        if hasattr(cls, "name") and hasattr(cls, "fields"):
            out.append(cls)
    return out


def test_roster_covers_every_source_subclass_is_registered():
    """每个具体 Source 子类都必须在注册名册里(防新源静默绕过名册)。"""
    from ipdb._registry import sources
    registered = {s.name for s in sources()}
    # 全量套件进程里 Source 的子类含测试夹具类(bare_a / keyedsrc / demo 等,
    # 定义在测试模块里),只认 _sources 包模块里定义的真实源。
    missing = sorted(c.name for c in _source_classes()
                     if c.__module__.startswith("ipdb._sources.")
                     and c.name not in registered)
    assert not missing, f"子类存在但未注册: {missing}"


def test_every_registered_source_payload_bytes_identical_to_plain_dumps(tmp_path):
    """名册级逐源断言:每个注册源按其声明 fields 合成的样例行,经共用写库
    循环攒进批列表的载荷字节,与旧写法(orjson.dumps 原样)逐字节相同,
    且类型是 bytes。它证明的是「共用双族循环对任何源名都产出等于原样的
    字节」:逐源循环喂的是同一份按源声明 fields 合成的样例行、走的是
    rebuild_dual_family 一遍分流那处调用点,不是各源自己 rebuild() 的
    实际写法(单族循环与 _strip_derivable 三处的字节证据由上面的参数化
    单元测试盖)。"""
    from ipdb._registry import sources
    from ipdb._sources._lmdb import rebuild_dual_family
    import ipdb._sources._lmdb as _lmdb

    srcs = sources()
    assert len(srcs) >= 40            # 名册规模兜底,防止 sources() 静默变空
    rows = [(f"10.0.{i // 256 % 256}.{i % 256}/32", None) for i in range(8)]
    rows += [(f"2001:db8::{i + 1}/128", None) for i in range(4)]
    for src in srcs:
        recs = []
        for cidr, _ in rows:
            ev = {"verdict": "test", "source": src.name}
            for j, f in enumerate(list(src.fields)[:5]):
                ev[str(f)] = f"v{j}"
            recs.append((cidr, [ev]))
        probe = _Probe()
        rebuild_dual_family(
            recs, tmp_path / f"{src.name}-t4.lmdb", tmp_path / f"{src.name}-t6.lmdb",
            on_commit4=lambda e, d: None, on_commit6=lambda e, d: None,
            intern_payloads=False, write_mode=probe, source_name=src.name)
        assert len(probe.batches) >= 1, f"[{src.name}] 没攒到批"
        for batch in probe.batches:
            for k, end_int, payload, tail, full in batch:
                assert type(payload) is bytes, f"[{src.name}] 载荷不是 bytes"
                ev = [e for c, e in recs
                      if _key_of(c) == k]
                assert ev, f"[{src.name}] 批里出现未知键 {k.hex()}"
                assert payload == orjson.dumps(ev[0]), (
                    f"[{src.name}] 载荷字节与 orjson.dumps 原样不同")


def _key_of(cidr: str) -> bytes:
    from ipdb._sources._lmdb import encode_key, encode_key6
    import ipaddress
    net = ipaddress.ip_network(cidr)
    fn = encode_key6 if net.version == 6 else encode_key
    return fn(int(net.network_address), net.prefixlen)
