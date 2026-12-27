"""只有键、没有 IP 行的源(ip_rows=False,#1069 前置)在管线里活下来。

钉什么(一个用例只钉一件事):
- 源类声明:ip_rows=False 必须 has_keys=True,否则 TypeError(fail-loud,
  声明自相矛盾不留半态);
- 重建:只键源连跑两轮都成功(IP 库恒 count=0、.ptr 照常推进)——这是
  主路径冒烟,不是守卫的判别用例;键车道严格守卫:第二轮 0 键行 +
  旧键库 >0 → RuntimeError、两族都停旧纪元(删守卫 → 本用例红);
  首建 0 键行放行 + WARNING 一次(首建也判失败 → 本用例红);
  ip_rows=True 混源(threatfox 形状)行为不变(0 键行只是 WARNING,
  IP 腿照常提交);
- 验收:键探针 key_sentinel_probe —— harvest_keys 抽 20 个规范键回查
  lookup_key,要求本源自身以指控判定作证;30 键全命中 pass=True、
  键库缺键 pass=False、不足 20 全取并写「样本不足」(宁少算,IP 哨兵
  同口径:pass 按实探数判;rc 契约与 IP 哨兵同一行
  sys.exit(0 if r["pass"] is not False else 1) —— 样本不足但全命中
  pass=True → rc 0,pass=False(含 NO-KEYS)→ rc 1);
- 状态:source_info 的 health 多 key_rows(键库 .count 旁证,没有键库
  → None)与 ip_rows 两格。

全部 fake/stub,零网络。
"""
import logging
import time
from pathlib import Path

import pytest

from ipdb._eval.sentinel import key_sentinel_probe
from ipdb._registry import Registry
from ipdb._source_base import Source
from ipdb._sources._lmdb import count_path, ptr_path
from ipdb._strkeys import keys_base, read_rows, rebuild_with_keys, stage_keys
from tests._wait import wait_until


class _Ev:
    """Evidence 同构最小桩(to_dict 形状,照 test_strkeys.py)。"""

    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return dict(self._d)


class _KeyedOnlySource(Source):
    """只键源桩:harvest 恒空(ip_rows=False 的声明义),键行走
    harvest_keys;rebuild 走真实 Source.rebuild 提交链。"""

    name = "keyedonly"
    filename = "keyedonly.csv"
    url = ""
    category = "threat"
    fields = ("marker",)
    has_keys = True
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明
    ip_rows = False

    def __init__(self, data_dir, keys=()):
        super().__init__(Path(data_dir))
        self._path.write_text("# keyed-only raw\n")
        self.keys = list(keys)

    def harvest(self):
        return iter(())

    def harvest_keys(self):
        for k in self.keys:
            yield k, _Ev({"classification_type": "c2-server",
                          "verdict": "malicious", "marker": k})


class _MixedSource(Source):
    """IP + 键混源(threatfox 形状):ip_rows 缺省 True,行为必须不变。"""

    name = "mixedsrc"
    filename = "mixedsrc.csv"
    url = ""
    category = "threat"
    fields = ("marker",)
    has_keys = True
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

    def __init__(self, data_dir, ips=("1.2.3.4",), keys=("a.example",)):
        super().__init__(Path(data_dir))
        self._path.write_text("\n".join(ips) + "\n")
        self.ips = list(ips)
        self.keys = list(keys)

    def harvest(self):
        for ip in self.ips:
            yield f"{ip}/32", _Ev({"classification_type": "c2-server",
                                   "verdict": "malicious"})

    def harvest_keys(self):
        for k in self.keys:
            yield k, _Ev({"classification_type": "bot",
                          "verdict": "malicious", "marker": k})


# ── 源类声明 ──────────────────────────────────────────────

def test_ip_rows_false_requires_has_keys():
    """ip_rows=False 而 has_keys 为假 = 声明自相矛盾 → TypeError,
    在类创建处 fail-loud(宁炸在登记期,不带病进重建)。"""
    with pytest.raises(TypeError, match="requires has_keys=True"):
        class _Bad(Source):
            name = "badkeyed"
            filename = "bad.csv"
            url = ""
            fields = ("marker",)
            ip_rows = False            # 声明没有 IP 行
            has_keys = False           # 却又没有键库 ── 不许


def test_has_keys_requires_key_types_declaration():
    """#1371 守卫(decisions.md D2):has_keys=True 而不声明 key_types
    → 类创建处 TypeError;反向(声明了 key_types 却没有键库)同样炸;
    非法值与乱序也炸(声明是前端子页签成员依据,序固定 domain→url→hash)。"""
    with pytest.raises(TypeError, match="requires a non-empty key_types"):
        class _NoDecl(Source):
            name = "nodecl"
            filename = "nodecl.csv"
            url = ""
            fields = ("marker",)
            has_keys = True            # 缺 key_types 声明 ── 不许

    with pytest.raises(TypeError, match="key_types declared but has_keys"):
        class _DeclNoKeys(Source):
            name = "declnokeys"
            filename = "declnokeys.csv"
            url = ""
            fields = ("marker",)
            key_types = ("domain",)    # 却又没有键库 ── 不许

    with pytest.raises(TypeError, match="unknown key_types value"):
        class _BadValue(Source):
            name = "badvalue"
            filename = "badvalue.csv"
            url = ""
            fields = ("marker",)
            has_keys = True
            key_types = ("domain", "ip")

    with pytest.raises(TypeError, match="out of fixed order"):
        class _BadOrder(Source):
            name = "badorder"
            filename = "badorder.csv"
            url = ""
            fields = ("marker",)
            has_keys = True
            key_types = ("url", "domain")   # 乱序 ── 不许


# ── 重建:主路径冒烟 + 键车道守卫 ────────────────────────────

def test_keyed_only_two_rounds_both_succeed(tmp_path):
    """只键源主路径冒烟:连跑两轮(键 3 行 → 5 行)都成功;IP 库 count
    恒 0;.ptr 照常推进;read_rows 读到 5 行。这不是守卫的判别用例 ——
    去掉任何放行开关它也绿(复证读数见 #1071 修批任务书第 0 节:基线
    语义下两轮 rebuild_with_keys 都不抛、count 都是 0)。"""
    src = _KeyedOnlySource(tmp_path, ["a.example", "b.example", "c.example"])
    n1 = rebuild_with_keys(src)
    assert n1 == 0
    ip_base = tmp_path / "keyedonly.csv.lmdb"
    assert int(count_path(ip_base).read_text()) == 0
    assert int(count_path(keys_base(src)).read_text()) == 3
    ptr1 = int(ptr_path(ip_base).read_text())

    # 等条件:原 sleep(0.02) 是给「新 raw 的 mtime 严格晚于上一轮纪元」
    # 留墙钟余量;现在记第一轮之后的墙钟,重写 raw 直到 st_mtime_ns 越过它,
    # 新纪元判定不靠固定秒数。
    wall_ns = time.time_ns()

    def _rewrite_raw_round2():
        src._path.write_text("# keyed-only raw round2\n")   # 生产口径:raw 重下
        return src._path.stat().st_mtime_ns > wall_ns
    wait_until(_rewrite_raw_round2, msg="raw mtime 未越过第一轮 wall_ns")
    src.keys = [f"k{i}.example" for i in range(5)]
    n2 = rebuild_with_keys(src)
    assert n2 == 0
    assert int(count_path(ip_base).read_text()) == 0    # IP count 恒 0
    assert int(ptr_path(ip_base).read_text()) > ptr1    # .ptr 推进新纪元
    assert int(count_path(keys_base(src)).read_text()) == 5
    assert read_rows(keys_base(src), "k1.example") == [
        {"classification_type": "c2-server", "verdict": "malicious",
         "marker": "k1.example"}]


def test_keyed_only_second_round_zero_keys_raises(tmp_path):
    """键车道对称严格守卫(变异②红位):第二轮键行 0 行而旧键库 3 行
    → RuntimeError,IP 腿未提交,两族都停旧纪元(.ptr 不变、read_rows
    仍 3 行)。只键源的下载损坏到一行键都产不出,闸就是这里。"""
    src = _KeyedOnlySource(tmp_path, ["a.example", "b.example", "c.example"])
    rebuild_with_keys(src)
    ip_base = tmp_path / "keyedonly.csv.lmdb"
    key_base = keys_base(src)
    ip_ptr1 = int(ptr_path(ip_base).read_text())
    key_ptr1 = int(ptr_path(key_base).read_text())

    wall_ns = time.time_ns()

    def _rewrite_raw_corrupt():
        src._path.write_text("# corrupted download: zero key rows\n")
        return src._path.stat().st_mtime_ns > wall_ns
    wait_until(_rewrite_raw_corrupt, msg="raw mtime 未越过第一轮 wall_ns")
    src.keys = []
    with pytest.raises(RuntimeError, match="keys harvest produced 0 rows but "
                                            "previous key store has 3"):
        rebuild_with_keys(src)
    assert int(ptr_path(ip_base).read_text()) == ip_ptr1     # IP 腿未提交
    assert int(ptr_path(key_base).read_text()) == key_ptr1   # 键库停在旧纪元
    assert int(count_path(key_base).read_text()) == 3
    assert len(read_rows(key_base, "a.example")) == 1
    assert not list(tmp_path.glob("*.strkeys.lmdb.*.new.*"))  # 无暂存残留


def test_keyed_only_first_build_zero_keys_allowed_with_warning(tmp_path,
                                                               caplog):
    """首建(没有旧键库)0 键行 → 放行,打 WARNING 一次(变异③红位:
    把首建 0 行也判失败 → 本用例红)。"""
    src = _KeyedOnlySource(tmp_path, [])
    with caplog.at_level("WARNING"):
        n = rebuild_with_keys(src)
    assert n == 0
    zero_warnings = [r for r in caplog.records
                     if "0 rows" in r.getMessage()
                     and r.levelno == logging.WARNING]
    assert len(zero_warnings) == 1
    # 两族空库照常落地(count=0)
    assert int(count_path(tmp_path / "keyedonly.csv.lmdb").read_text()) == 0


def test_mixed_source_behavior_unchanged(tmp_path, caplog):
    """ip_rows=True 混源(threatfox 形状)行为不变:第二轮键行 0 行只是
    stage_keys 的 WARNING、键库保留,IP 腿照常提交(stage_keys 现行口径)。"""
    src = _MixedSource(tmp_path, ips=("1.2.3.4", "5.6.7.8"),
                       keys=["a.example", "b.example"])
    n1 = rebuild_with_keys(src)
    assert n1 == 2
    ip_base = tmp_path / "mixedsrc.csv.lmdb"
    key_base = keys_base(src)
    key_ptr1 = int(ptr_path(key_base).read_text())

    wall_ns = time.time_ns()

    def _rewrite_raw_mixed():
        src._path.write_text("203.0.113.9\n")     # TEST-NET,不在 infra 噪声名单
        return src._path.stat().st_mtime_ns > wall_ns
    wait_until(_rewrite_raw_mixed, msg="raw mtime 未越过第一轮 wall_ns")
    src.ips = ["203.0.113.9"]
    src.keys = []
    with caplog.at_level("WARNING"):
        n2 = rebuild_with_keys(src)
    assert n2 == 1                                  # IP 腿照常提交
    assert int(count_path(ip_base).read_text()) == 1
    assert int(ptr_path(key_base).read_text()) == key_ptr1   # 旧键库保留
    assert len(read_rows(key_base, "a.example")) == 1
    assert any("keeping old key store" in r.getMessage()
               for r in caplog.records)


# ── 验收:键探针 ──────────────────────────────────────────

def _payload(source, key):
    """lookup_key 命中载荷:本源自身以指控 verdict 作证
    (_own_accusing_ctypes 消费的形状,照 test_eval_sentinel._hit)。"""
    return {
        "classifications": {
            "c2-server": {
                "type": "c2-server", "verdict": "malicious", "detected": True,
                "details": [{"source": source, "verdict": "malicious",
                             "reliability": 0.5}],
            }
        },
        "threat": {"verdict": "malicious", "confidence": 80,
                   "types": ["c2-server"], "is_cdn": False},
    }


def _stub_lookup(results):
    # #1371:sentinel 必须显式透传 enforce_key_types=False(评估面不受
    # 按类型开关管);关键字必填 + 断言取值,撤掉 sentinel 的透传本桩必红。
    def fn(key, *, enforce_key_types):
        assert enforce_key_types is False, (
            "sentinel 必须显式传 enforce_key_types=False")
        return results.get(key, {"classifications": {}})
    return fn


KEYS30 = [f"evil{i:02d}.example" for i in range(30)]


def test_key_sentinel_all_hit_pass_true(tmp_path):
    """30 个键全在库:抽 20 个全命中 → pass=True(ok=20, n=20)。"""
    src = _KeyedOnlySource(tmp_path, KEYS30)
    results = {k: _payload("keyedonly", k) for k in KEYS30}
    r = key_sentinel_probe(src, _stub_lookup(results))
    assert r["pass"] is True and r["ok"] == 20 and r["n"] == 20
    assert r["status"] == "OK"
    assert all(p["actual"] == "accusing" for p in r["probes"])


def test_key_sentinel_missing_keys_fail_closed(tmp_path):
    """键库缺 5 个键(harvest 30、库 25):抽中的键里有库里没有的 →
    not-accused → pass=False(rc 1;CLI 出口与 IP 哨兵同一行)。"""
    src = _KeyedOnlySource(tmp_path, KEYS30)
    present = set(KEYS30[:25])                      # 拿掉最后 5 个
    r = key_sentinel_probe(src, _stub_lookup(
        {k: _payload("keyedonly", k) for k in present}))
    assert r["pass"] is False
    assert r["ok"] < 20
    assert any(p["actual"] == "not-accused" for p in r["probes"])


def test_key_sentinel_other_source_echo_not_substitute(tmp_path):
    """他源回声不顶替(哲学 3):命中载荷的证人是别的源 → not 计入。"""
    src = _KeyedOnlySource(tmp_path, KEYS30)
    r = key_sentinel_probe(src, _stub_lookup(
        {k: _payload("someoneelse", k) for k in KEYS30}))
    assert r["pass"] is False
    assert all(p["actual"].startswith("accused-by-others[")
               for p in r["probes"])


def test_key_sentinel_insufficient_sample_notes_shortfall(tmp_path):
    """键不足 20 → 全取、按实探数判,结论写「样本不足」。

    rc 口径(写进注释,与 IP 哨兵同款「宁少算」):CLI 出口是同一行
    sys.exit(0 if r["pass"] is not False else 1) —— 样本不足但全命中
    → pass=True → rc 0;这不是放水,IP 哨兵对「成员不足 n 全取」同判。"""
    keys12 = KEYS30[:12]
    src = _KeyedOnlySource(tmp_path, keys12)
    r = key_sentinel_probe(src, _stub_lookup(
        {k: _payload("keyedonly", k) for k in keys12}))
    assert r["pass"] is True
    assert r["n"] == 12
    assert "样本不足" in (r.get("reason") or "")


def test_key_sentinel_no_keys_fail_closed(tmp_path):
    """0 键行 → 无探针可回查,fail-closed(pass=False → rc 1,无证据≠生效)。"""
    src = _KeyedOnlySource(tmp_path, [])
    r = key_sentinel_probe(src, _stub_lookup({}))
    assert r["pass"] is False and r["n"] == 0
    assert r["status"] == "NO-KEYS"


def test_key_sentinel_end_to_end_registry_lookup_key(tmp_path):
    """端到端:真键库 + Registry.lookup_key —— 探针回查的是「本源自己
    以指控判定作证」的生产读路径。"""
    src = _KeyedOnlySource(tmp_path, KEYS30)
    staged = stage_keys(src)
    staged.commit()
    reg = Registry(sources=[src])
    assert "c2-server" in reg.lookup_key("evil00.example")["classifications"]
    r = key_sentinel_probe(src, reg.lookup_key)
    assert r["pass"] is True and r["ok"] == 20


# ── 状态面 ────────────────────────────────────────────────

def test_source_info_reports_key_rows_and_ip_rows(tmp_path):
    """只键源一轮后 health.key_rows == 5、record_count == 0、ip_rows=False;
    没有键库的源 key_rows 为 None。"""
    src = _KeyedOnlySource(tmp_path, [f"k{i}.example" for i in range(5)])
    reg = Registry(sources=[src])
    info0 = reg.source_info(src)
    assert info0["health"]["key_rows"] is None      # 键库未建
    rebuild_with_keys(src)
    info = reg.source_info(src)
    assert info["health"]["key_rows"] == 5
    assert info["health"]["record_count"] == 0
    assert info["health"]["ip_rows"] is False


def test_source_info_plain_source_key_rows_none(tmp_path):
    """纯 IP 源(has_keys 缺省 False,Source 基类直系):没建过键库,
    health.key_rows 恒 None、ip_rows 恒 True(缺省)。"""
    class _PlainSource(Source):
        name = "plainsrc"
        filename = "plainsrc.csv"
        url = ""
        category = "threat"
        fields = ("marker",)          # has_keys/ip_rows 都不声明 = 基类缺省

    plain = _PlainSource(tmp_path)
    reg = Registry(sources=[plain])
    info = reg.source_info(plain)
    assert info["health"]["key_rows"] is None
    assert info["health"]["ip_rows"] is True        # 缺省 True


# ── 继承覆盖 / 缺原始文件 / .count 损坏 ─────────────

def test_ip_rows_declaration_inheritance_rules():
    """声明沿继承链收紧不放宽(#1071 评审 A.7):父类 ip_rows=False +
    has_keys=True 合法登记;子类把 has_keys 改回 False = 放宽 →
    TypeError(类创建处即炸);子类保持 has_keys=True → 不抛。"""
    class _Parent(Source):
        name = "parentkeyed"
        filename = "parent.csv"
        url = ""
        fields = ("marker",)
        ip_rows = False
        has_keys = True
        key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

    with pytest.raises(TypeError, match="requires has_keys=True"):
        class _ChildRelaxes(_Parent):
            has_keys = False          # 放宽:没有 IP 行又把证据索引丢了

    class _ChildKeeps(_Parent):
        has_keys = True
        key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

    class _ChildInherits(_Parent):
        pass

    assert _ChildKeeps.ip_rows is False and _ChildKeeps.has_keys is True
    assert _ChildInherits.ip_rows is False and _ChildInherits.has_keys is True


def test_keyed_only_missing_raw_file_rebuild_is_noop(tmp_path):
    """原始文件缺失(#982 同口径,#1071 评审 A.7):不写原始文件就
    rebuild_with_keys → 返回 0,什么都不建 —— IP 两族与键库的 .ptr
    都不存在,数据目录里没有 .new.<pid> 暂存目录。"""
    src = _KeyedOnlySource(tmp_path, ["a.example"])
    src._path.unlink()                    # 模拟下载缺席(桩构造时写了文件)
    n = rebuild_with_keys(src)
    assert n == 0
    assert not ptr_path(tmp_path / "keyedonly.csv.lmdb").exists()
    assert not ptr_path(tmp_path / "keyedonly.csv.v6.lmdb").exists()
    assert not ptr_path(keys_base(src)).exists()
    assert not list(tmp_path.glob("*new*"))     # 无暂存残留


def test_key_count_corrupt_rejected_as_has_history(tmp_path):
    """键库 .count 在而读不出整数 = 按「有历史」守死(#1071 P2-5,
    _lmdb._zero_records_guard grill Q1 同律):这一轮 0 键 → RuntimeError
    (文案带 .count unreadable),两族停旧纪元;.count 不存在才是首建,
    放行。"""
    src = _KeyedOnlySource(tmp_path, ["a.example", "b.example", "c.example"])
    rebuild_with_keys(src)
    key_base = keys_base(src)
    ip_base = tmp_path / "keyedonly.csv.lmdb"
    ip_ptr1 = int(ptr_path(ip_base).read_text())
    key_ptr1 = int(ptr_path(key_base).read_text())

    count_path(key_base).write_text("abc")     # 损坏 .count
    wall_ns = time.time_ns()

    def _rewrite_raw_corrupt2():
        src._path.write_text("# corrupted download: zero key rows\n")
        return src._path.stat().st_mtime_ns > wall_ns
    wait_until(_rewrite_raw_corrupt2, msg="raw mtime 未越过第一轮 wall_ns")
    src.keys = []
    with pytest.raises(RuntimeError, match=r"\.count unreadable"):
        rebuild_with_keys(src)
    assert int(ptr_path(ip_base).read_text()) == ip_ptr1     # IP 腿未提交
    assert int(ptr_path(key_base).read_text()) == key_ptr1   # 键库停旧纪元

    # .count 不存在 = 首建口径,0 键放行(不抛)
    (tmp_path / "fresh").mkdir()               # 桩构造要写原始文件,先建目录
    fresh = _KeyedOnlySource(tmp_path / "fresh", [])
    assert rebuild_with_keys(fresh) == 0
