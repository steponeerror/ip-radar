"""scripts/backup_rehearsal.py 单测(#550 备份恢复演练)。

跑法(仓根,backend venv 解释器): pytest scripts/test_backup_rehearsal.py -q

钉什么(每条想清楚在什么变异下会红):
- families():STRING concat 布局(_sources/_lmdb.py 禁 with_suffix)——
  改成 with_suffix 会把 `.lmdb` 段吃掉,路径形状断言红;
- check_envs():.count 旁证 ↔ env entries 逐族对账,对不上/旁证缺席/纪元
  目录缺席都要具名红——「去掉记录数对账」的变异(票面变异证据③)在
  test_script_reports_count_mismatch 红:夹具故意 .count=2 / env=3,脚本
  输出必须含「≠ env entries」明细,删掉对账步骤该明细消失、断言红;
  「改回 stat() 计数」的变异(评审建议改3)也在同一条红:夹具 env 带
  payloads 命名子库(主库多一条键字面 b"payloads" 的登记记录),stat()
  = 逐键数+1,与 .count 对不上;
- 演练脚本对好夹具的第 1/3 样零失败(check_envs 直接断言)。
第 2 样(真查询)走真镜像,夹具造不出 70 源全绿的 registry——绿证据 =
在真 .eval-prod-data 上实跑一次,输出贴 impl-report(票面要求)。
"""
import hashlib
import os
import struct
import subprocess
import sys
from pathlib import Path

from types import SimpleNamespace

import lmdb
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup_rehearsal as br  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "backup_rehearsal.py"


def _make_family(data_dir: Path, name: str, epoch: int, keys: int,
                 count: int | None, plen_tail: bool = True,
                 start: int | None = None) -> Path:
    """造一族:<name>.lmdb.<epoch>/ 真 LMDB env + <name>.lmdb.ptr +
    <name>.lmdb.count 旁证(count=None = 不写旁证)。键格式默认 #575
    之后写侧现役新格式(_sources/_lmdb.py encode_key/encode_key6:起点
    4/16 字节大端 + 1 字节前缀长度尾字节,共 5/17 字节);plen_tail=False
    造旧格式裸起点键(4/16 字节,已撤源旧纪元族仍如此,如 sblam)。
    env 带 payloads 命名子库并放一条记录(#550 评审建议改3):真写方
    (_sources/_lmdb.py)提交时主库含键字面 b"payloads" 的登记记录,
    .count 同律减 1 —— 夹具同形,「改回 stat() 计数」的变异才会红。"""
    key_w = 16 if name.endswith(".v6.lmdb") else 4
    if start is None:
        start = 0 if key_w == 16 else 10_000

    def _key(i: int) -> bytes:
        k = (struct.pack(">QQ", 0, i) if key_w == 16
             else struct.pack(">I", start + i))
        return k + bytes((128 if key_w == 16 else 32,)) if plen_tail else k
    base = data_dir / name
    env_dir = data_dir / f"{name}.{epoch}"
    env = lmdb.open(str(env_dir), map_size=1 << 20, subdir=True, max_dbs=2)
    psub = env.open_db(b"payloads")  # 登记记录落在主库(键字面 b"payloads")
    with env.begin(write=True, db=psub) as txn:
        txn.put(struct.pack(">I", 99_000), struct.pack(">I", 99_001))
    with env.begin(write=True) as txn:
        for i in range(keys):
            txn.put(_key(i), struct.pack(">I", 20_000 + i))
    env.close()
    (data_dir / f"{name}.ptr").write_text(f"{epoch}\n")
    if count is not None:
        (data_dir / f"{name}.count").write_text(f"{count}\n")
    return base


@pytest.fixture()
def good_dir(tmp_path: Path) -> Path:
    """对得上的迷你镜像:v4 族 count=3=entries;v6 族同样平。"""
    _make_family(tmp_path, "alpha.csv.lmdb", epoch=7, keys=3, count=3)
    _make_family(tmp_path, "beta.txt.v6.lmdb", epoch=2, keys=1, count=1)
    return tmp_path


def _make_strkeys_family(data_dir: Path, name: str, epoch: int, entries: int,
                         count: int | None) -> Path:
    """造一个非 IP 键库族(#981 B2):<name>.strkeys.lmdb.<epoch> 单库 env
    (entries 个 37 字节摘要键,无 payloads 登记键)+ ptr + .count 旁证。"""
    base = data_dir / name
    env_dir = data_dir / f"{name}.{epoch}"
    env = lmdb.open(str(env_dir), map_size=1 << 20, subdir=True)
    with env.begin(write=True) as txn:
        for i in range(entries):
            k = hashlib.sha256(f"k{i}".encode()).digest() + b"\x00" + struct.pack(">I", 0)
            txn.put(k, b'{"k":"k0","e":{}}')
    env.close()
    (data_dir / f"{name}.ptr").write_text(f"{epoch}\n")
    if count is not None:
        (data_dir / f"{name}.count").write_text(f"{count}\n")
    return base


def test_families_string_concat_layout(good_dir: Path):
    """族清单路径形状:base/env/count 全按 STRING concat(.lmdb 段不被
    with_suffix 吃掉),v6 族按 `.v6.lmdb` 结尾识别。"""
    fams = br.families(good_dir)
    assert [f["base"].name for f in fams] == ["alpha.csv.lmdb", "beta.txt.v6.lmdb"]
    alpha = fams[0]
    assert alpha["env_dir"].name == "alpha.csv.lmdb.7"
    assert alpha["count_path"].name == "alpha.csv.lmdb.count"
    assert alpha["v6"] is False and fams[1]["v6"] is True


def test_check_envs_green_when_count_matches(good_dir: Path):
    """对得上:check_envs 零失败,entries 记进族清单(第 1+3 样绿态)。"""
    opened, fails = br.check_envs(good_dir)
    assert fails == []
    assert {f["base"].name: f["entries"] for f in opened} == {
        "alpha.csv.lmdb": 3, "beta.txt.v6.lmdb": 1}


def test_script_reports_count_mismatch(tmp_path: Path):
    """票面变异证据③的判别测试:.count=2 / env entries=3 的夹具,演练脚本
    必须红且输出含「≠ env entries」记录数明细——实现里去掉对账那步,该
    明细消失、本测试红(exit code 不够判别:lookup 腿在夹具上必败,rc 恒 1)。
    全程 subprocess:脚本会把 IP_RADAR_DATA_DIR 指到夹具,不污染本进程。"""
    _make_family(tmp_path, "alpha.csv.lmdb", epoch=7, keys=3, count=2)
    r = subprocess.run([sys.executable, str(SCRIPT), str(tmp_path)],
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "≠ env entries" in r.stdout, r.stdout
    assert "REHEARSAL fail" in r.stdout


def test_env_dir_absent_is_named_failure(tmp_path: Path):
    """ptr 在场但纪元目录缺席(半截 rsync 形态):具名失败,不静默。"""
    _make_family(tmp_path, "alpha.csv.lmdb", epoch=7, keys=1, count=1)  # 旧纪元仍在
    (tmp_path / "alpha.csv.lmdb.ptr").write_text("9\n")  # ptr 指向缺席的纪元 9
    opened, fails = br.check_envs(tmp_path)
    assert len(fails) == 1 and "纪元目录缺席" in fails[0]
    assert opened == []


def test_missing_data_dir_fails_fast(tmp_path: Path):
    """目录不存在:REHEARSAL fail 退出 1(不进任何核对)。"""
    r = subprocess.run([sys.executable, str(SCRIPT), str(tmp_path / "nope")],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 1
    assert "数据目录不存在" in r.stdout


# ── lookup 抽样键长(#1142:#575 后写侧键尾带 plen 字节)──


def _run_lookup_probe(tmp_path: Path, samples: int, seed: int,
                      monkeypatch=None, sampled: list[str] | None = None):
    """在夹具目录上跑 lookup_probe 并还原进程 env/sys.path
    (lookup_probe 会硬设 IP_RADAR_DATA_DIR / IP_RADAR_POOL_CHILD)。
    传 monkeypatch 时把 ipdb._registry.lookup 换成记录参数的桩(不真查,
    抽到的地址记进 sampled;真实查询腿由真镜像复跑覆盖,夹具造不出 70 源
    registry)。lookup_probe 在 env 设好后 import ipdb._registry,同进程
    同模块对象,先 patch 后调即可拦到。"""
    saved = {k: os.environ.get(k) for k in ("IP_RADAR_DATA_DIR",
                                           "IP_RADAR_POOL_CHILD")}
    sys_path = list(sys.path)
    try:
        if monkeypatch is not None:
            os.environ["IP_RADAR_DATA_DIR"] = str(tmp_path)
            os.environ["IP_RADAR_POOL_CHILD"] = "1"
            sys.path.insert(0, str(Path(__file__).resolve().parents[1]
                                   / "backend"))
            import ipdb._registry as registry  # noqa: PLC0415

            def _stub(ip: str):
                sampled.append(ip)
                return SimpleNamespace(error=None,
                                       classifications=("stub",), attributes=())
            monkeypatch.setattr(registry, "lookup", _stub)
            sys.path[:] = sys_path
        return br.lookup_probe(tmp_path, samples=samples, seed=seed,
                               opened=br.check_envs(tmp_path)[0])
    finally:
        sys.path[:] = sys_path
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_new_format_keys_are_sampled(tmp_path: Path, monkeypatch):
    """#1142 核心:#575 后写侧新格式键(v4 5 字节 / v6 17 字节,尾字节
    plen)必须能被抽到并还原成 IP —— 抽样不得因键长多 1 字节而拒收
    (修复前:全拒收 → 抽样不足,本条红)。
    钉死样本集(#1142 评审 P2):v4 族 start=0x71000000(首字节 0x71 ≥
    b"payloads" 的 0x70),数据键整体排在登记键之后,set_range 落在登记键
    的窗口最大化 —— seed 固定后 rng 序列确定,能稳定打到那条 8 字节
    b"payloads" 登记键。「去掉键长判定」的变异会把它的前 4 字节 0x7061796c
    还原成 112.97.121.108 计入样本,「不含 112.97.121.108」红;「把截取
    写成 key[1:key_w+1]」的变异把所有样本错位一字节,不在样本集里,红。"""
    _make_family(tmp_path, "alpha.csv.lmdb", epoch=7, keys=3, count=3,
                 start=0x71000000)          # 数据键 113.0.0.0/1/2(新格式)
    _make_family(tmp_path, "beta.txt.v6.lmdb", epoch=2, keys=2, count=2)
    sampled: list[str] = []
    fails = _run_lookup_probe(tmp_path, samples=4, seed=1,
                              monkeypatch=monkeypatch, sampled=sampled)
    assert not any("抽样不足" in f for f in fails), fails
    # 夹具数据键:v4 = 113.0.0.0/1/2,v6 = ::/::1;登记键误切片 = 112.97.121.108
    expected = {"113.0.0.0", "113.0.0.1", "113.0.0.2", "::", "::1"}
    assert set(sampled) <= expected, sampled
    assert "112.97.121.108" not in sampled, sampled


def test_old_format_keys_still_sampled(tmp_path: Path):
    """向后兼容:旧格式裸起点键(4/16 字节,已撤源旧纪元族如 sblam
    仍如此)照旧能被抽到。"""
    _make_family(tmp_path, "gamma.csv.lmdb", epoch=3, keys=2, count=2,
                 plen_tail=False)
    fails = _run_lookup_probe(tmp_path, samples=2, seed=1)
    assert not any("抽样不足" in f for f in fails), fails


# ── strkeys 族(#981 B2)──


def _make_strkeys_family_fmt2(data_dir: Path, name: str, epoch: int,
                              entries: int, count: int | None) -> Path:
    """格式 2 键库夹具(ADR 0031 的 T1866-b 张)。行值 = 模板号 + 规范键
    (库键仍是 37 字节的摘要形状),templates 命名子库带一条模板
    (主库多一条模板子库登记键)。"""
    base = data_dir / name
    env_dir = data_dir / f"{name}.{epoch}"
    env = lmdb.open(str(env_dir), map_size=1 << 20, subdir=True, max_dbs=2)
    with env.begin(write=True) as txn:
        for i in range(entries):
            k = hashlib.sha256(f"k{i}".encode()).digest() + b"\x00" + \
                struct.pack(">I", 0)
            txn.put(k, b"\x01\x00\x00\x00\x00k0")
    tpl_db = env.open_db(b"templates", create=True)
    with env.begin(write=True, db=tpl_db) as txn:
        txn.put(struct.pack(">I", 0), b'{"e":{}}')
    env.close()
    (data_dir / f"{name}.ptr").write_text(f"{epoch}\n")
    if count is not None:
        (data_dir / f"{name}.count").write_text(f"{count}\n")
    return base


def test_strkeys_fmt2_templates_registration_excluded(tmp_path: Path):
    """T1866-b:格式 2 键库的 templates 登记键不进 .count 对账——夹具
    entries=2=env 主库 37 字节键数(主库另有 b"templates" 登记键),对账
    必须平;NON_ROW_KEYS 排除名单漏掉 b"templates" 时本条红(变异证据)。"""
    assert b"templates" in br.NON_ROW_KEYS
    _make_strkeys_family_fmt2(tmp_path, "urlhaus.csv.strkeys.lmdb",
                              epoch=3, entries=2, count=2)
    opened, fails = br.check_envs(tmp_path)
    assert fails == []
    assert opened[0]["entries"] == 2


def test_strkeys_family_count_mismatch_named_failure(tmp_path: Path):
    """strkeys 族 entries ≠ .count:对账照常生效、具名失败(变异面:
    families 漏标 strkeys 或对账跳过 strkeys 族,本条红)。"""
    d1 = tmp_path / "mismatch"
    d1.mkdir()
    _make_strkeys_family(d1, "threatfox.csv.strkeys.lmdb",
                         epoch=3, entries=2, count=3)
    fams = br.families(d1)
    assert len(fams) == 1 and fams[0]["strkeys"] is True
    opened, fails = br.check_envs(d1)
    assert len(fails) == 1 and "≠ env entries" in fails[0]
    # 对得上的形态:零失败(单库无 payloads 登记键,逐键数 = 行数)
    d2 = tmp_path / "match"
    d2.mkdir()
    _make_strkeys_family(d2, "threatfox.csv.strkeys.lmdb",
                         epoch=3, entries=2, count=2)
    _make_strkeys_family(d2, "urlhaus.csv.strkeys.lmdb",
                         epoch=1, entries=4, count=4)
    opened, fails = br.check_envs(d2)
    assert fails == []
    assert {f["base"].name: f["entries"] for f in opened} == {
        "threatfox.csv.strkeys.lmdb": 2, "urlhaus.csv.strkeys.lmdb": 4}


def test_strkeys_family_not_in_sampling_pool(tmp_path: Path, monkeypatch):
    """strkeys 族不进 lookup 抽样池:只有 strkeys 族可抽时抽样池判空
    (若实现漏排除,池非空 → 会报「抽样不足」而不是「抽样池空」,本条红)。
    lookup_probe 会改进程 env,用 try/finally 原样还原。"""
    _make_strkeys_family(tmp_path, "threatfox.csv.strkeys.lmdb",
                         epoch=3, entries=2, count=2)
    saved = {k: os.environ.get(k) for k in ("IP_RADAR_DATA_DIR",
                                           "IP_RADAR_POOL_CHILD")}
    sys_path = list(sys.path)
    try:
        fails = br.lookup_probe(tmp_path, samples=5, seed=1,
                                opened=br.check_envs(tmp_path)[0])
    finally:
        sys.path[:] = sys_path
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    assert any("抽样池空" in f for f in fails), fails


# ── 哈希留档族(#1046 H5)──


def _make_retention_family(data_dir: Path, epoch: int, entries: int,
                           count: int | None) -> Path:
    """造一个哈希留档族(<data_dir>/hash-retention/index.lmdb.<epoch>):
    stats 子库放 entries 条(键 = 算法 1 字节 + 摘要 + 源编号 2 字节,
    值 = 定长 17 字节统计值,_layout._STATS_STRUCT 口径),evidence 子库
    放 1 条,ptr + .count 旁证(count=None = 不写)。.count 写方是
    _store.py:431-433 的 str(n_stats) = stats 子库条数。"""
    root = data_dir / "hash-retention"
    root.mkdir(parents=True, exist_ok=True)
    base = root / "index.lmdb"
    env_dir = root / f"index.lmdb.{epoch}"
    env = lmdb.open(str(env_dir), map_size=1 << 20, subdir=True, max_dbs=2)
    sdb = env.open_db(b"stats")
    edb = env.open_db(b"evidence")
    with env.begin(write=True, db=sdb) as txn:
        for i in range(entries):
            k = (bytes((1,)) + hashlib.sha256(f"h{i}".encode()).digest()
                 + struct.pack(">H", i + 1))
            txn.put(k, b"\x00" * 17)
    with env.begin(write=True, db=edb) as txn:
        txn.put(bytes((1,)) + hashlib.sha256(b"h0").digest()
                + struct.pack(">H", 1), b'[{"e":1}]')
    env.close()
    (root / "index.lmdb.ptr").write_text(f"{epoch}\n")
    if count is not None:
        (root / "index.lmdb.count").write_text(f"{count}\n")
    return base


def test_retention_family_flagged(tmp_path: Path):
    """families() 把 hash-retention/index.lmdb 族标 retention=True
    (双判据:文件名 + 目录名;strkeys 不受影响)。"""
    _make_retention_family(tmp_path, epoch=5, entries=2, count=2)
    _make_strkeys_family(tmp_path, "threatfox.csv.strkeys.lmdb", epoch=1,
                         entries=1, count=1)
    fams = {f["base"].relative_to(tmp_path).as_posix(): f for f in br.families(tmp_path)}
    assert fams["hash-retention/index.lmdb"]["retention"] is True
    assert fams["threatfox.csv.strkeys.lmdb"]["retention"] is False


def test_retention_family_count_reconciles(tmp_path: Path):
    """留档族对账平:stats 子库逐键数 == .count(check_envs 零失败)。
    变异 M2(留档族仍数主库)在此红:主库空,0 ≠ count。"""
    _make_retention_family(tmp_path, epoch=5, entries=3, count=3)
    opened, fails = br.check_envs(tmp_path)
    assert fails == []
    assert {f["base"].name: f["entries"] for f in opened} == {"index.lmdb": 3}


def test_retention_family_count_mismatch_named_failure(tmp_path: Path):
    """.count 故意写错 → 具名失败含「≠ env entries」(对账对留档族生效)。"""
    _make_retention_family(tmp_path, epoch=5, entries=2, count=4)
    opened, fails = br.check_envs(tmp_path)
    assert len(fails) == 1 and "≠ env entries" in fails[0]
    assert opened[0]["entries"] == 2


def test_retention_stats_unreadable_named_failure(tmp_path: Path, monkeypatch):
    """stats 子库游标读不出(#1046 评审 P2-3:月轮热拷贝可能撕裂)→ 具名
    失败行含「stats 子库读不出」,不是 traceback。游标抛错用包装 env 模拟
    (真撕裂难夹具;except lmdb.Error 的捕面才是本条钉的)。"""
    _make_retention_family(tmp_path, epoch=5, entries=3, count=3)
    real_open, real_error = br.lmdb.open, br.lmdb.Error

    class _BoomTxn:
        def __init__(self, rt):
            self._rt = rt

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def cursor(self, db=None):
            raise real_error("simulated hot-copy tear")

    class _BoomEnv:
        def __init__(self, re):
            self._re = re

        def open_db(self, key, txn=None):
            return self._re.open_db(key, txn=txn._rt if txn is not None else None)

        def begin(self):
            return _BoomTxn(self._re.begin())

        def close(self):
            self._re.close()

    monkeypatch.setattr(br.lmdb, "open", lambda *a, **k: _BoomEnv(real_open(*a, **k)))
    opened, fails = br.check_envs(tmp_path)
    assert opened == []
    assert len(fails) == 1 and "stats 子库读不出" in fails[0], fails


def test_retention_family_not_in_sampling_pool(tmp_path: Path, monkeypatch):
    """留档族不进 lookup 抽样池:只有留档族可抽时抽样池判空(键 = 算法
    + 摘要 + 源编号,抽不出 IP;若实现漏排除,池非空 → 报「抽样不足」,
    本条红)。env 还原写法照 strkeys 同款用例。"""
    _make_retention_family(tmp_path, epoch=5, entries=2, count=2)
    saved = {k: os.environ.get(k) for k in ("IP_RADAR_DATA_DIR",
                                           "IP_RADAR_POOL_CHILD")}
    sys_path = list(sys.path)
    try:
        fails = br.lookup_probe(tmp_path, samples=5, seed=1,
                                opened=br.check_envs(tmp_path)[0])
    finally:
        sys.path[:] = sys_path
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    assert any("抽样池空" in f for f in fails), fails


# ── 反查索引子库(#1031 K1)──


def _make_strkeys_family_with_revindex(data_dir: Path, name: str, epoch: int,
                                       entries: int, count: int | None) -> Path:
    """「entries 行证据 + 1 个 revindex 命名子库 + .count 写 entries」的
    键库族(K1 之后现役纪元的真实形状:主库多一条键字面 b"revindex"
    的登记记录)。"""
    base = _make_strkeys_family(data_dir, name, epoch, entries, count)
    env_dir = data_dir / f"{name}.{epoch}"
    env = lmdb.open(str(env_dir), map_size=1 << 20, subdir=True, max_dbs=1)
    rdb = env.open_db(b"revindex")          # 登记记录落在主库
    with env.begin(write=True, db=rdb) as txn:
        txn.put(b"d" * 32 + b"\x00" + struct.pack(">I", 0), b"v")
    env.close()
    return base


def test_strkeys_family_with_reverse_index_subdb_counts_rows_only(tmp_path):
    """K1 #1031:带反查索引子库的键库族,逐键数跳过 b"revindex" 登记
    记录后仍等于行数 → check_envs 零失败、entries == 行数。"""
    d = tmp_path / "with_subdb"
    d.mkdir()
    _make_strkeys_family_with_revindex(d, "threatfox.csv.strkeys.lmdb",
                                       epoch=2, entries=2, count=2)
    opened, fails = br.check_envs(d)
    assert fails == []
    assert {f["base"].name: f["entries"] for f in opened} == {
        "threatfox.csv.strkeys.lmdb": 2}


def test_strkeys_family_extra_evidence_key_still_reported(tmp_path):
    """K1 #1031:只多跳过子库名那一条——别的多键照样报「≠ env entries」
    (证明对账没有改松)。"""
    d = tmp_path / "extra_key"
    d.mkdir()
    base = _make_strkeys_family_with_revindex(d, "urlhaus.csv.strkeys.lmdb",
                                              epoch=1, entries=2, count=2)
    # 再塞一条 37 字节键(真键形状),.count 少 1 → 恰好一条对账失败
    env_dir = d / "urlhaus.csv.strkeys.lmdb.1"
    env = lmdb.open(str(env_dir), map_size=1 << 20, subdir=True)
    with env.begin(write=True) as txn:
        txn.put(hashlib.sha256(b"ghost").digest() + b"\x00"
                + struct.pack(">I", 0), b'{"k":"ghost","e":{}}')
    env.close()
    opened, fails = br.check_envs(d)
    assert len(fails) == 1 and "≠ env entries" in fails[0]
    assert opened[0]["entries"] == 3
    del base
