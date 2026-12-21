import gzip
import logging
import os
import shutil
from collections.abc import Iterator
from pathlib import Path

# 源底座(#248):本类原为唯一无基类源,手抄全套生命周期;现挂
# SourceBase(load/_load_v6_side/health 随底座),自有 download/parse/rebuild
# 与查询整形(经 _shape_result 钩子调 _shape)保留。
from ._base import DEFAULT_USER_AGENT, SourceBase
from ._download import download_file, CancelToken
# #630:query/_query6 覆写删除、随基类;仅剩整形钩子用的代表记录帮手
# 保留在模块级(_lmdb 无反向 import,模块级安全)。
from ._lmdb import representative_record

logger = logging.getLogger(__name__)


class IPinfoLiteSource(SourceBase):
    name = "ipinfo_lite"
    # #1622 数据许可声明;#1747:ipinfo.io ToS 禁向第三方 reproduce/
    # distribute 数据库、允许向自己终端用户展示(部分冲突,2026-12-21 所有者裁)——
    # 展示保留,导出面摘除见 _stix_export._EXPORT_EXCLUDED_SOURCES。
# #1791(2026-12-22 所有者裁):条款要点 = 禁再分发、允许展示
# (facts-1741-licenses.md);按 2026-12-22 所有者裁决只记录不采取动作,
# 照常运行与导出。
    data_license = "unknown"
    attribution = {"name": "IPinfo", "url": "https://ipinfo.io"}
    category = "geo_asn"
    # 底座 __init__ 由此派生 _path/_lmdb_base/v6 族路径(与原手抄同值,
    # #248 收编;url 无类属性 — 取数走 _url property 读 IPINFO_TOKEN)
    filename = "ipinfo_lite.csv"
    fields = ("country_code", "asn", "as_name", "ip_range")
    stale_days = 7
    reliability = 0.95
    # SM-F1:旧声明 (is_hosting, is_mobile) 当时为幻影已去键——本源只产
    # country/asn/as_name/ip_range/as_domain;is_mobile 后由 jp_mobile_carriers
    # 补上生产者(#1178,2026-12-18 入 ASSET_SLOTS),is_hosting 真生产者是
    # ip2proxy(DCH)/cloud_ranges(未声明,有意不扩面)。
    authoritative_for = ()
    # 本源覆写 rebuild,infra_noise_filter 开关不生效(#567);只产网段的
    # 地理类源用不上,显式声明是 #531 契约(基类默认已翻 True)
    infra_noise_filter = False
    # #667:字典化在类属性上关(底座 SourceBase.intern_payloads,rebuild 传
    # 属性不再写死),本源是首例(#658)。本源载荷带原始网段 _net(_records
    # 里逐行带上),330 万行全唯一(dedup_table.py payloads/键 ≈ 1.000;
    # dedup_table.py 真身在文档仓 docs/reports/2026-11-29-lookup-parallel/658/dev/ 下),
    # 字典化零收益,却要每批把 pidx 随机序反查树整棵弄脏——本地写盘
    # 11,337MB(产物 10 倍)、服务器(2GB 内存 + 机械盘)100 万行后每秒
    # <350 行、v6 腿建不完;关掉后写盘 2,259MB、双腿 77.1s(vs 96.6s)。
    # 数字出处(文档仓,不入主仓;数字记在工单 #667):docs/reports/2026-11-29-lookup-parallel/658/设计草案-658.md
    # §1(原型旧 CSV;产物尺寸实测见同目录 work-log-impl1.md G3:镜像 4.1M
    # 行上内联产物反而小 v4 −14.6% / v6 −25.0%)。读侧双形态兼容,其它源
    # 不受影响(底座缺省仍 True = 字典化)。
    intern_payloads = False
    # #658 PR3b:本源是写法开关第二个开者(BatchedWriteMode:不用
    # writemap、有序输入走 put(append=True)、不压实)。依据:①两族输入
    # 100% 有序(事实包 fact-pack-impl3.md §2:v4 1,315,550 行、v6
    # 1,992,392 行,键降序均 0);②服务器原型读数(2026-11-30/12-01,
    # 新机 203.88.116.84):不用 writemap + 追加 + 不压实,两腿 319 秒
    # 建完、RSS 峰值 anon 170MB + file 13MB(现行写法本机峰值 844MB)、
    # 产物不比压实后大、接口看护最慢 78ms(README-pr3b-proto.md);
    # ③追加回退逐行安全,回退次数落日志 append_fallback=N。开法规则
    # (#704 起五源已翻缺省):缺省 legacy;内联源可翻 batched(无需
    # 名单);字典化源须进 _BATCHED_DICTIONARY_ALLOWLIST,守卫
    # backend/tests/source_infra/test_batched_write_mode_guard.py。
    rebuild_write_mode = "batched"
    records_sorted = True
    # eval 元数据(S21/S33):默认 B/False 随源底座继承(原手抄同款值)。

    def __init__(self, data_dir: Path):
        super().__init__(data_dir)
        self._gz_path = data_dir / "ipinfo_lite.csv.gz"

    @property
    def _url(self) -> str:
        # token 使用点读取(sources-redesign T1 2026-10-17):admin API 热改
        # env 即时生效;启动时已设的行为逐字节等价。
        token = os.environ.get("IPINFO_TOKEN", "").strip()
        return (
            f"https://ipinfo.io/data/ipinfo_lite.csv.gz?token={token}"
            if token
            else ""
        )

    @property
    def download_host(self) -> str | None:
        # Stable vendor host even before IPINFO_TOKEN is configured — used for
        # UX labeling, not as a readiness signal (_url="" still means "no fetch").
        return "ipinfo.io"

    def download(self, token: CancelToken | None = None) -> None:
        if not self._url:
            logger.warning("IPINFO_TOKEN not set, skipping IPinfo Lite download")
            return
        self._data_dir.mkdir(parents=True, exist_ok=True)
        logger.info("Downloading IPinfo Lite...")
        try:
            download_file(self._url, self._gz_path, token=token,
                          headers={"User-Agent": DEFAULT_USER_AGENT})
            # F-5: 解压流式落 scratch 再 replace(atomic_write_bytes 同款
            # 语义;解压后 ~2M 行不整体进内存)。旧直写在 copyfileobj 半途
            # kill/ENOSPC 会留下半份 CSV、mtime 新鲜 → 重启后当新证据提交。
            # 失败时 scratch 由 finally 清理,旧 _path 字节级不动。
            scratch = self._path.with_name(self._path.name + ".dl")
            try:
                with gzip.open(self._gz_path, "rb") as f_in, \
                        open(scratch, "wb") as f_out:
                    shutil.copyfileobj(f_in, f_out)
                with open(scratch, "r", encoding="utf-8") as f:
                    line_count = sum(1 for _ in f)
                if line_count == 0:
                    raise RuntimeError("Downloaded file is empty")
                os.replace(scratch, self._path)
            finally:
                scratch.unlink(missing_ok=True)
            self._gz_path.unlink(missing_ok=True)
            logger.info(f"Downloaded IPinfo Lite ({line_count} lines)")
        finally:
            if self._gz_path.exists():
                self._gz_path.unlink(missing_ok=True)

    def _member_rows(self) -> Iterator[tuple[object, dict]]:
        """行级成员流:(已解析网络对象, 载荷 dict)(#1672,design-1506
        §5.2):原 rebuild 读循环逐字抽出(CSV 列位拼装 → ip_network);
        rebuild 消费它流式提交,member_networks 投影 str(net)——读循环
        只存在一份。网络对象不转串(#658 PR3c 同由:每行 16.5µs 里解析占
        12µs,fact-pack-impl3 §1);载荷里 _net 仍存原字符串,载荷字节
        不变。无噪声闸(地理类源用不上,#567)。"""
        import csv as _csv
        import ipaddress as _ipa
        with open(self._path, "r", encoding="utf-8") as f:
            reader = _csv.reader(f)
            next(reader, None)
            for row in reader:
                if len(row) < 8:
                    continue
                network, country_code, asn, as_name, as_domain = (
                    row[0], row[2], row[5], row[6], row[7])
                country_name = row[1].strip() if len(row) > 1 else ""
                continent_code = row[4].strip() if len(row) > 4 else ""
                try:
                    net = _ipa.ip_network(network, strict=False)   # v4+v6 网络
                except (ValueError, _ipa.AddressValueError,
                        _ipa.NetmaskValueError):
                    continue
                asn_val: int | str = "N/A"
                has_asn = False
                if asn.startswith("AS"):
                    try:
                        asn_val = int(asn[2:]); has_asn = True
                    except ValueError:
                        pass
                elif asn:
                    try:
                        asn_val = int(asn); has_asn = True
                    except ValueError:
                        pass
                val = {
                    "country_code": country_code,
                    "asn": asn_val,
                    "as_name": as_name or as_domain or "N/A",
                    "has_asn": has_asn,
                    "_net": network,
                }
                if continent_code:
                    val["continent_code"] = continent_code
                if country_name:
                    val["country_name"] = country_name
                if as_domain:
                    val["as_domain"] = as_domain
                # #658 PR3c:交出已解析的网络对象(本就在解析,别解析完
                # 又转回字符串让写库侧再解析一遍;每行 16.5µs 里解析占
                # 12µs,fact-pack-impl3 §1)。载荷里 _net 仍存原字符串,
                # 载荷字节不变。
                yield net, val

    def member_networks(self) -> Iterator[str]:
        """成员网段生成器(#1672,design-1506 §5.2):_member_rows 的
        网段串投影;rebuild 与采样共用同一份「谁是成员」事实。"""
        for net, _val in self._member_rows():
            yield str(net)

    def rebuild(self, progress=None) -> int:
        """字典化在类属性 intern_payloads 上关(本源 = False),
        commit_dual_family 读这个属性(#658 PR3a 起 rebuild 不转传);
        理由与数字见类属性 intern_payloads 的注释(#658/#667)。

        #1672:读循环收进 _member_rows()(经 member_networks 同一底);
        本方法只剩流式提交包装。"""
        from ._lmdb import Auto, commit_dual_family
        if not self._path.exists():
            return 0

        def _records():
            yield from self._member_rows()

        # 流式双族(3.4M 行 OOM 纪律):_records 为生成器函数,每次调用
        # 返回新迭代器(#658 PR3c 起一遍分流只调一次),不物化。覆盖数经
        # cov=Auto 循环内统计;六态回写收口 commit_dual_family(#656)。
        # #658:关字典化(理由见本方法 docstring)。total_est 不传(缺省
        # 0,进度条不定态 --%):与收口前逐字相同(#656 评审必改 1——
        # 原直调就没传,加了就是新行为)。
        return commit_dual_family(
            self, _records, cov4=Auto, cov6=Auto,
            progress=progress)

    @staticmethod
    def _shape(node: dict) -> dict:
        """node → 对外 dict(v4/v6 两族共用):补 ip_range 槽、剔内部键。"""
        result: dict = {"country_code": node["country_code"], "ip_range": node["_net"]}
        if node["has_asn"]:
            result["asn"] = node["asn"]
            result["as_name"] = node["as_name"]
        for k in ("continent_code", "country_name", "as_domain"):
            if k in node:
                result[k] = node[k]
        return result

    def _shape_result(self, raw, *, ip_version: int):
        """整形钩子(#630,原 query/_query6 覆写的尾段上收,两族同一个):
        代表记录过 _shape(node → 对外 dict,补 ip_range 槽、剔内部键)。"""
        node = representative_record(raw)
        if node is None:
            return {}
        return self._shape(node)
