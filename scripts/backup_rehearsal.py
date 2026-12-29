#!/usr/bin/env python3
"""备份恢复演练(#550):拿一份月轮镜像当数据目录,只读起一次真实查询,核对三样。

背景(#550 / 调研 #549 表第 19 行):月轮 scripts/monthly_eval.sh 每月把生产
数据卷 rsync 到本机 `.eval-prod-data`(经 backend/ipdb/_eval/gate_mirror.py
SYNC_FACES 三面),这是全项目唯一的自动异地副本 —— 范围 = LMDB 源数据;
SQLite 热拷贝可能撕裂,不在本验证范围(MANUAL「备份与恢复」同款界线)。
但在本脚本之前没有任何地方把它叫备份,也从未验证过能从它恢复。本脚本 =
恢复演练:证明「镜像目录当 IP_RADAR_DATA_DIR 起一个只读查询进程」这条恢复
路是通的。

核对三样(票面口径,逐条落 `REHEARSAL ok|fail` 尾行,退出码 0/1):
  1. 镜像清单里的源都能打开:每个 `<base>.lmdb.ptr` 指向的当前纪元 env
     只读打开成功(lmdb.open readonly,open_env_read 同参;真查询路径另由
     第 2 样覆盖:registry.load_db 后逐源查 load_error)。
  2. 随机抽 N(缺省 20)个地址查得到结果:从各源 v4 主库键空间 set_range
     随机抽地址(键 = 大端 start_ip,旧格式 4/16 字节;#575 后新格式尾带
     1 字节 plen 共 5/17 字节,见 _sources/_lmdb.py encode_key 注释),
     ipdb._registry.load_db() 后逐个 lookup——查不抛异常即过(留证据计数:
     其中多少条带证人)。
  3. 旁证文件 `.lmdb.count` 的记录数和清单对得上:每族 .count 旁证
     (= commit 时从主库 entries 回写的键数,DQ-2)与 LMDB env 主库
     entries 实数逐一相等;留档族例外——它的 .count 走 stats 子库
     (主库是空的,数据全在 stats/evidence 命名子库,#1046 H5)。
     注:mirror-manifest.json 只有全库 files/bytes,
     无逐源记录数,故「清单」口径 = 每族 .count 旁证 ↔ env 实数。

用法(解释器必须带 lmdb,即 backend venv):
  backend/.venv/bin/python scripts/backup_rehearsal.py <镜像目录> \
      [--samples 20] [--seed 20261128]
只读纪律:全程 IP_RADAR_POOL_CHILD=1(硬设,不用 setdefault —— 预置成空
串会静默失效,scripts/audit_same_start.py:137 先例;该开关只挡 cleanup_stale
/drop_staging,_sources/_lmdb.py:466/:504;另有两处条件写:infra_services
投影不一致重物化 _sources/infra_services.py:88-94、stopforumspam 删旧 .txt
_sources/stopforumspam.py:83-106 —— 除两处条件写外零写),
scripts/fusion_replay_gate.py 文件头同款。

测试:scripts/test_backup_rehearsal.py(夹具=手工造的迷你数据目录;变异
证据③=去掉第 3 样核对后,对不上的夹具不再红)。
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import random
import struct
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_SEED = 20261128          # 固定 seed:同镜像重跑抽到同一组地址(可复现)
# 主库里的命名子库登记键(T1866-b:templates = ADR 0031 格式 2 键库的
# 模板子库,与 payloads / revindex 同法排除;.count 对账不算它们)。
NON_ROW_KEYS = (b"payloads", b"revindex", b"templates")

import lmdb  # noqa: E402  (backend venv;用法行见模块 docstring)


def families(data_dir: Path) -> list[dict]:
    """扫 `<base>.lmdb.ptr` 得源族清单(base 如 `abuseipdb.txt.lmdb`,
    v6 族 base 以 `.v6.lmdb` 结尾)。epoch/计数文件路径均按 STRING concat
    布局(_sources/_lmdb.py,禁 with_suffix)。非 IP 键库族(#981 B2:
    base 以 `.strkeys.lmdb` 结尾)打 strkeys=True 标记;entries 对 .count
    对账对它照常生效(单库,无 payloads 登记键,逐键数即行数;反查索引
    子库的登记记录同样跳过,#1031)。哈希留档族(#1046 H5:base 名为
    index.lmdb 且目录名为 hash-retention,双判据防别的库将来也叫
    index.lmdb)打 retention=True 标记;它的库键 = 算法 1 字节 + 摘要
    + 源编号 2 字节(_layout.py 的 hash_key),抽不出 IP,抽样池排除
    (与 strkeys 同款待遇但语义不同——键宽、子库形状、对账口径都不
    同,不合用一个布尔)。"""
    out = []
    for ptr in sorted(data_dir.rglob("*.lmdb.ptr")):
        if ".flat." in ptr.name:
            # 扁平读派生件的 ptr(#2195 N2):`.lmdb.flat.ptr` 同样匹配
            # 上面的 glob;扁平文件是从 LMDB 纪元派生的只读件、可随时由
            # build 重生,不进备份口径(丢了不丢证据)。
            continue
        base = ptr.parent / ptr.name[:-len(".ptr")]
        out.append({
            "base": base,
            "ptr": ptr,
            "env_dir": Path(f"{base}.{ptr.read_text().strip()}"),
            "count_path": Path(f"{base}.count"),
            "v6": base.name.endswith(".v6.lmdb"),
            "strkeys": base.name.endswith(".strkeys.lmdb"),
            "retention": (base.name == "index.lmdb"
                          and base.parent.name == "hash-retention"),
        })
    return out


def open_readonly(env_dir: Path):
    """查询侧同参只读打开(readonly + lock=False + readahead=False,
    _lmdb.open_env_read 同款;演练不注册句柄表,用完即关)。"""
    return lmdb.open(str(env_dir), readonly=True, lock=False, subdir=True,
                     readahead=False, max_dbs=2)   # payloads(+留档 stats/evidence)子库


def check_envs(data_dir: Path) -> tuple[list[dict], list[str]]:
    """第 1+3 样:逐族打开当前纪元 env,env 主库 entries 与 .count 旁证对账。
    返回 (带 entries 的族清单, 失败明细)。ptr 不可读/纪元目录缺席/env 打不开
    /count 旁证缺席或对不上,都是失败项(无证据≠清白)。"""
    fails: list[str] = []
    opened: list[dict] = []
    for fam in families(data_dir):
        label = fam["base"].relative_to(data_dir).as_posix()
        try:
            epoch = fam["ptr"].read_text().strip()
        except OSError as e:
            fails.append(f"{label}: ptr 不可读({e})")
            continue
        if not fam["env_dir"].is_dir():
            fails.append(f"{label}: 纪元目录缺席(ptr={epoch})")
            continue
        try:
            env = open_readonly(fam["env_dir"])
        except lmdb.Error as e:
            fails.append(f"{label}: env 打不开({e})")
            continue
        try:
            if fam["retention"]:
                # 留档族(#1046 H5):主库是空的,数据全在 stats/evidence
                # 两个命名子库(_index.py:29-30);.count 写的是 stats 子库
                # 条数(_store.py:431-433 写 str(n_stats)),故对账数 stats
                # 子库逐键,与 .count 对。open_readonly 的 max_dbs=2 正好
                # 放下两个子库。子库打不开(open_db 抛错)= 具名失败。
                n_keys = 0
                with env.begin() as txn:
                    try:
                        sdb = env.open_db(b"stats", txn=txn)
                        for _k, _v in txn.cursor(db=sdb):
                            n_keys += 1
                    except lmdb.Error as e:
                        # 留档索引每轮原地写(_index.py:94-96),月轮 rsync 热拷贝
                        # 可能同步到半截:子库登记/读都坏,具名失败不抛裸 traceback
                        # (#1046 评审 P2-3)。
                        fails.append(f"{label}: stats 子库读不出({e})")
                        continue
            else:
                # 主库实键数逐键游标数(排除 payloads 命名子库的登记记录,键字面
                # b"payloads" 8 字节,与 4/5、16/17 字节 IP 键不可能撞):不用 stat()-1——
                # .count 写方同律减 1(_sources/_lmdb.py:830),但那支 premised on
                # 提交 env 恒带 payloads 子库;演练面对的目录可能来自任意历史纪元,
                # 逐键数才是无前提的对账口径。键序 memcmp,IP 键 4/5、16/17 字节
                # 定长(#575 后新格式尾带 plen 字节,已撤源旧纪元族仍 4/16 裸起点)。
                # 键库族(#1031 起)还要跳过反查索引子库的登记记录:键字面
                # b"revindex"(= ipdb._revindex.REVINDEX_DB_NAME,两处要一起改;
                # 这里不 import ipdb——本函数在数据目录环境变量设好之前就可能
                # 被调用,import ipdb 会把数据目录路径定下来,conftest.py:15-21 注)
                n_keys = 0
                with env.begin() as txn:
                    cur = txn.cursor()
                    for k, _ in cur:
                        # templates 登记键(ADR 0031 格式 2 键库的子库,
                        # 键字面 b"templates")与 payloads / revindex 同法排除;
                        # 引用常量 NON_ROW_KEYS(#1883 评审 P2-2:行内字面
                        # 元组是死常量,名单漏掉 templates 时变异不红)
                        if k not in NON_ROW_KEYS:
                            n_keys += 1
        finally:
            env.close()
        opened.append({**fam, "entries": n_keys})
        try:
            counted = int(fam["count_path"].read_text().strip())
        except (OSError, ValueError):
            fails.append(f"{label}: .count 旁证缺席/不可读(entries={n_keys})")
            continue
        if counted != n_keys:
            fails.append(f"{label}: .count={counted} ≠ env entries={n_keys}"
                         "(记录数对不上)")
    return opened, fails


def lookup_probe(data_dir: Path, samples: int, seed: int,
                 opened: list[dict]) -> list[str]:
    """第 2 样:镜像当数据目录只读起真实查询(load_db + 逐源 load_error 检查
    + 随机抽地址 lookup)。返回失败明细(空=过)。须在设好 IP_RADAR_DATA_DIR
    后由 main 调用(import ipdb 前置,数据目录单一真源)。opened = main 里
    check_envs 已得的健康族清单(传参复用,不重跑全库逐键数)。"""
    os.environ["IP_RADAR_POOL_CHILD"] = "1"  # 硬设;理由见模块 docstring 只读纪律
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    sys.path.insert(0, str(REPO / "backend"))
    import ipdb._registry as registry  # noqa: PLC0415  (env 设好后才能 import)
    from ipdb._sources import _lmdb  # noqa: PLC0415  (同上;幂等 opener 见下)

    fails: list[str] = []
    registry.load_db()
    broken = [s.name for s in registry.sources()
              if getattr(s, "load_error", None)]
    if broken:
        fails.append(f"load_db 后 {len(broken)} 源 load_error: "
                     f"{', '.join(sorted(broken)[:8])}"
                     f"{'…' if len(broken) > 8 else ''}")

    # 抽样池:第 1 样里健康的族(v4+v6 都入池),随机取族 —— 首版固定
    # i%len(v4) 只抽字典序前 20 个 v4 族,其余 v4 与全部 v6 族永不入查
    # (#550 评审建议改1)。键 = 大端 start_ip(#575 后新格式尾带 plen 字节,
    # 抽样两种键长都收,见下);set_range 到随机键取
    # 首个 ≥ 键 = 均匀覆盖键空间的抽法。strkeys 族(#981 B2)不入池:
    # 它的库键是 37 字节摘要(sha256 + NUL + 序号),抽不出 IP。留档族
    # (#1046 H5)同样不入池:库键 = 算法 1 字节 + 摘要 + 源编号 2 字节。
    pool = [f for f in opened
            if f["entries"] > 0 and not f.get("strkeys")
            and not f.get("retention")]
    if not pool:
        return fails + ["抽样池空:无健康族可抽地址"]
    rng = random.Random(seed)
    picked: list[str] = []
    # 重抽上限:非数据键(payloads 登记记录键字面 b"payloads" 排在多数
    # IP 键之后;#550 真镜像演练实测 20 抽中 2 次落在它上面)不算样本,
    # 重抽到够数;上限防异常族把抽样拖死(全跳过时具名失败,不装绿)。
    max_tries = samples * 10
    tries = 0
    while len(picked) < samples and tries < max_tries:
        tries += 1
        fam = pool[rng.randrange(len(pool))]
        key_w = 16 if fam["v6"] else 4
        # 复用查询侧幂等 opener(_lmdb.open_env_read,进程内同路径缓存):
        # 同族被抽中多次/registry 已开同路径 env 时,raw lmdb.open 二次开
        # 同一进程同一 env 报 "already open in this process"(#550 真镜像
        # 演练实录:首版 i%len(v4) 恰好前 20 族不重复才没踩;随机抽样
        # 必然会重复)。env 归 registry 句柄表管,不 close(显式 close
        # 会作废 registry 名下同路径句柄,open_env_read docstring 明令)。
        env = _lmdb.open_env_read(fam["env_dir"])
        with env.begin() as txn:
            cur = txn.cursor()
            want = (struct.pack(">QQ", rng.getrandbits(64), rng.getrandbits(64))
                    if key_w == 16 else struct.pack(">I", rng.getrandbits(32)))
            if not cur.set_range(want) or not cur.key():
                cur.first()
            key = cur.key()
        # #1142:键长即格式标签(#575 后写侧键尾带 plen 字节,键 5/17 字节;
        # 已撤源旧纪元族仍为 4/16 字节裸起点)。两种都收,新格式截尾字节
        # 还原 IP;其它键长(payloads 8 字节登记键/异常)重抽不计样本。
        # #1142 评审后:起点截取统一走 _lmdb.key_start(读侧一个概念一个
        # 拼写,_sources/_lmdb.py 同一函数;旧格式原样返回,新格式去尾 plen
        # 字节),再按族分宽判严格性 —— 起点段宽度 ≠ 本族键宽的键(payloads
        # 8 字节登记键/异常键长)重抽不计样本,与原键长判定等价。
        start = _lmdb.key_start(key)
        if len(start) != key_w:
            continue  # 落在 payloads 登记键/异常键长:重抽,不计样本
        picked.append(str(ipaddress.ip_address(start)))
    if len(picked) < samples:
        fails.append(f"抽样不足: {len(picked)}/{samples}"
                     f"({tries} 次重抽仍拿不够合法数据键)")

    ok_n = with_evidence = 0
    for ip in picked:
        try:
            res = registry.lookup(ip)
        except Exception as e:  # noqa: BLE001  (演练面:任何异常都是恢复路不通)
            fails.append(f"lookup({ip}) 抛异常: {type(e).__name__}: {e}")
            continue
        if res.error is not None:
            fails.append(f"lookup({ip}) 返回错误: {res.error}")
            continue
        ok_n += 1
        if res.classifications or res.attributes:
            with_evidence += 1
    if ok_n < len(picked):
        fails.append(f"lookup 成功 {ok_n}/{len(picked)}(须全过)")
    # #550 评审建议改2:查得到还要查得「有内容」—— 全不带证人/陈述判失败
    # (骨架键查得出但零佐证 = 半残镜像,不装绿;逐条计数原样保留留证)
    if ok_n and with_evidence == 0:
        fails.append(f"lookup {ok_n} 条全不带证人/陈述(镜像可能只有骨架键)")
    lmdb_n = sum(1 for s in registry.sources()
                 if getattr(s, "lmdb_backed", True))
    strkeys_n = sum(1 for f in opened if f.get("strkeys"))
    retention_n = sum(1 for f in opened if f.get("retention"))
    print(f"-- lookup 抽样(seed={seed}): {ok_n}/{len(picked)} 成功,"
          f"其中 {with_evidence} 条带证人/陈述")
    print(f"-- 面对账: 注册表 LMDB 源 {lmdb_n} ↔ 镜像族 {len(opened)}"
          f"(其中 strkeys 族 {strkeys_n} 个、哈希留档族 {retention_n} 个"
          "(不在抽样池)"
          ";供人比对;逐族 .count 键数对账在第 3 样已判)")
    return fails


def main() -> int:
    ap = argparse.ArgumentParser(description="备份恢复演练(#550;镜像目录只读)")
    ap.add_argument("data_dir", type=Path, help="镜像数据目录(如 .eval-prod-data)")
    ap.add_argument("--samples", type=int, default=20, help="抽查处数(缺省 20)")
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED,
                    help=f"抽样 seed(缺省 {DEFAULT_SEED},可复现)")
    args = ap.parse_args()
    data_dir = args.data_dir.resolve()
    if not data_dir.is_dir():
        print(f"REHEARSAL fail: 数据目录不存在: {data_dir}")
        return 1

    print(f"==> 演练数据目录: {data_dir}(只读;IP_RADAR_POOL_CHILD=1)")
    fams = families(data_dir)
    print(f"==> 源族(ptr 在场): {len(fams)} 族(v6 {sum(f['v6'] for f in fams)})")

    # os.environ 先于一切 ipdb import(数据目录单一真源);check_envs 不依赖
    # ipdb,lookup_probe 内部才 import。
    os.environ["IP_RADAR_POOL_CHILD"] = "1"  # 硬设;理由见模块 docstring 只读纪律
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    opened, env_fails = check_envs(data_dir)
    for f in env_fails:
        print(f"  FAIL {f}")
    fails = list(env_fails)

    fails += lookup_probe(data_dir, args.samples, args.seed, opened)

    if fails:
        print(f"REHEARSAL fail({len(fails)} 项不达标):")
        for f in fails:
            print(f"  - {f}")
        return 1
    print(f"REHEARSAL ok: {len(fams)} 族 env 全开、.count 对账全平、"
          f"lookup {args.samples} 抽查全过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
