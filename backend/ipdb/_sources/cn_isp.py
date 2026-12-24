import logging
from collections.abc import Iterator
from pathlib import Path

from .._source_base import Source, error_tail
from ._base import DEFAULT_USER_AGENT, _pure_comment_line
from ._download import (
    CancelToken, CancelledError, atomic_write_bytes, download_file, redact_url)
# #497 第二张:裸 urlopen 收回公共传输层(此前全仓唯一绕开传输层的源:
# 无重试、无截断检测、无重定向绊线——事实包 §8 第 5 条),经 _retry
# 共享件,判据/次数/退避与其余 70 源同一套。
from ._retry import with_retries
# #630:load/query 覆写删除、随基类(SourceBase);仅剩整形钩子用的代表
# 记录帮手保留在模块级(_lmdb 无反向 import,模块级安全)。
from ._lmdb import representative_record

logger = logging.getLogger(__name__)

_ISP_BASE_URL = "https://ispip.clang.cn"
_ISP_FILES = {
    "chinatelecom": ("CN", "中国电信"),
    "unicom_cnc": ("CN", "中国联通"),
    "cmcc": ("CN", "中国移动"),
    "chinabtn": ("CN", "中国广电"),
    "cernet": ("CN", "教育网"),
    "gwbn": ("CN", "长宽宽带"),
    "othernet": ("CN", "其他"),
    "hk": ("HK", "香港"),
    "mo": ("MO", "澳门"),
    "tw": ("TW", "台湾"),
}


def _count_cidr_lines(data: bytes) -> int:
    """#1964:一段 CIDR 列表体里 _member_rows 收得下的行数(非纯注释、
    ip_network(strict=False) 可解析);守卫与读侧同一解析器。"""
    import ipaddress as _ipa
    n = 0
    for line in data.decode("utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or _pure_comment_line(line):
            continue
        try:
            _ipa.ip_network(line, strict=False)
        except (ValueError, _ipa.AddressValueError,
                _ipa.NetmaskValueError):
            continue
        n += 1
    return n


class ChineseISPSource(Source):
    name = "cn_isp"
    # #1622 数据许可声明(多文件聚合(国内 ISP 网段);各上游无许可声明入档)
    data_license = "unknown"
    attribution = {"name": "cn_isp data publishers (see module docstring)", "url": "https://github.com/gaoyifan/china-operator-ip"}
    category = "geo_asn"
    fields = ("country_code", "carrier", "is_isp", "ip_range")
    url = ""  # 多文件源:download() 迭代 _ISP_FILES,无单一权威 URL,
              # 底座 download_host 随空 url 返回 None
    stale_days = 7
    reliability = 0.85
    filename = "cn_isp"   # Source base sets _lmdb_base = data_dir/"cn_isp.lmdb"
    # 本源覆写 rebuild,infra_noise_filter 开关不生效(#567);只产网段的
    # 地理类源用不上,显式声明是 #531 契约(基类默认已翻 True)
    infra_noise_filter = False
    # #667:载荷去重率 ≈ 1.011(v4,带 _net;文档仓
    # docs/reports/2026-11-29-lookup-parallel/658/dev/ 下的 dedup_table.py
    # 同口径)
    # ≥ 0.9 → 证据内联,不字典化。原 #658 时显式豁免另票处理,本票(#667,
    # 主人裁 2026-11-30)兑现。读数出处(文档仓,不入主仓;数字记在工单 #667) docs/reports/2026-11-29-lookup-
    # parallel/667/work-log.md。
    # #1866 PR-3 I-P3:可推导字段 _net(CSV 原文网段串)写库剥成 None、
    # 原串进行值尾部,读侧按键算回(ADR 0031 决策二);字典化仍关(去重
    # 率过线前提不变)。
    derivable_fields = ("_net",)
    intern_payloads = False

    def __init__(self, data_dir: Path):
        super().__init__(data_dir)   # _data_dir, _path, _lmdb_base, _pair4, _count, _loaded_at
        self._isp_dir = data_dir / "isp"
        # 多 feed 源:数据在 isp/ 子目录,基类 _path(data_dir/cn_isp)从不落盘。
        # 指向目录让 scheduler._read_mtime 拿到真实内容 mtime(目录 mtime 随
        # 任一 feed 重写前进,与 cloud_ranges 目录同机制);否则种子/content_age/
        # reconcile 全失明 → cn_isp 恒报 stale 误警且永不自愈(2026-10-03 线上)。
        self._path = self._isp_dir

    def download(self, token: CancelToken | None = None) -> None:
        """逐 feed 下载(SA-F1,cloud_ranges 模式):单 feed 失败/空响应 →
        保留旧文件不再 unlink,失败 feed 名记 self.last_partial_failure;
        全挂才 raise。旧实现失败即删旧文件 — 捕获异常路径删旧好证据。

        #497 第二张:传输改走 download_file(经 with_retries)——截断
        检测与重定向绊线随公共层到位;每个 feed 先落 scratch 再读字节,
        空响应判断(内容判断,不重试)与 atomic_write_bytes 落地顺序
        不变。逐 feed 失败只记 warning、保留旧文件,全挂才 raise;
        last_partial_failure 语义不变。CancelledError 在记账前原样上抛
        (折进 failed 会吞取消:#497 第一张评审返工同款,otx 分页循环
        同判例)。"""
        self._isp_dir.mkdir(parents=True, exist_ok=True)
        logger.info(f"Downloading Chinese ISP data from {redact_url(_ISP_BASE_URL)}...")
        failed: list[str] = []
        errors: dict[str, str] = {}   # #880 修批 P2-1:家名 → 错误尾摘(同轮语义)
        zero_entry: list[str] = []    # #1964:200-OK 但零条目的路
        for isp_name in _ISP_FILES:
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            url = f"{_ISP_BASE_URL}/{isp_name}.txt"
            dest = self._isp_dir / f"{isp_name}.txt"
            scratch = dest.with_name(dest.name + ".dl")
            try:
                with_retries(
                    lambda: download_file(
                        url, scratch, token=token,
                        headers={"User-Agent": DEFAULT_USER_AGENT}),
                    what=self.name, token=token, log=logger)
                data = scratch.read_bytes()
                if not data.strip():
                    logger.warning(f"Empty response for {isp_name}")
                    failed.append(isp_name)
                    errors[isp_name] = "empty response"   # #880 修批 P2-1(malicious_ip 同式)
                    continue
                # #1964:200-OK 非空体也可能是纯注释/错误页;0 条可解析
                # 行 = 这一路抓取失败,走既有 failed 记账(单家保旧)。
                # 快照 isp/ 十家全非空、无「合法为空」依据(facts-1964 §3)。
                if _count_cidr_lines(data) == 0:
                    logger.warning(f"{isp_name}: no entries parsed")
                    failed.append(isp_name)
                    errors[isp_name] = "no entries parsed; likely an error page"
                    zero_entry.append(isp_name)
                    continue
                atomic_write_bytes(dest, data)
                newline = b'\n'
                logger.info(f"Downloaded {isp_name}.txt ({data.count(newline)} lines)")
            except CancelledError:
                raise
            except Exception as e:
                failed.append(isp_name)
                errors[isp_name] = error_tail(e)   # #880 修批 P2-1
                logger.warning(
                    f"Failed to download {isp_name}.txt: {e} — keeping existing file")
            finally:
                scratch.unlink(missing_ok=True)
        self.last_partial_failure = failed
        self.last_partial_errors = errors   # #880 修批 P2-1:同轮覆写
        if len(failed) == len(_ISP_FILES):
            if len(zero_entry) == len(_ISP_FILES):
                # #1964:全部路 200-OK 零条目 = 整次失败,文案带
                # no entries parsed(归 parse);混合网络失败走旧文案。
                raise RuntimeError(
                    f"{self.name}: no entries parsed; likely an error page, "
                    "existing data file kept")
            raise RuntimeError("all CN ISP files failed to download")

    def _member_rows(self) -> Iterator[tuple[str, str, str]]:
        """行级成员流:(原始网段行, country, label)(#1672,design-1506
        §5.2):原 rebuild 读循环逐字抽出(逐 feed 文件序,坏行丢弃),
        rebuild 消费它做「其他」让位裁决与累积;member_networks 投影网段
        行。无噪声闸(cn_isp 基础设施开关不生效,#567)。"""
        import ipaddress as _ipa
        for isp_name, (country, label) in _ISP_FILES.items():
            path = self._isp_dir / f"{isp_name}.txt"
            if not path.exists():
                logger.warning(f"Missing ISP file: {path}")
                continue
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        _ipa.ip_network(line, strict=False)
                    except (ValueError, _ipa.AddressValueError,
                            _ipa.NetmaskValueError):
                        continue
                    yield line, country, label

    def member_networks(self) -> Iterator[str]:
        """成员网段生成器(#1672,design-1506 §5.2):_member_rows 的
        网段行投影(跨 feed 重复行按文件序重复出现);rebuild 与采样共用
        同一份「谁是成员」事实。"""
        for line, _country, _label in self._member_rows():
            yield line

    def rebuild(self, progress=None) -> int:
        # #1672:读循环收进 _member_rows()(经 member_networks 同一底);
        # 本方法只剩「其他」让位裁决、累积与提交。
        from ._lmdb import commit_dual_family, raw_signature
        from ._rebuild_tail import covered_counts

        # #675 返工必改 1:先读后提交(同 blocklist_de),签名在读循环
        # 之前预取,读窗口纳入守卫。
        raw_sig0 = raw_signature(self._path, self._data_files)

        best: dict[str, dict] = {}
        for line, country, label in self._member_rows():
            existing = best.get(line)
            if existing and existing["isp"] != "其他" and label == "其他":
                continue
            best[line] = {"country_code": country, "isp": label, "_net": line}
        cov4, cov6 = covered_counts(best)
        return commit_dual_family(
            self, best.items(), cov4=cov4, cov6=cov6, progress=progress,
            raw_sig0=raw_sig0)   # #675 返工必改 1:读前预取签名透传(intern_payloads 由本函数从 owner 读,#658 PR3a)

    def _shape_result(self, raw, *, ip_version: int):
        """整形钩子(#630,原 query 覆写的尾段上收):代表记录 → 四键 dict
        (country_code/is_isp/carrier/ip_range)。只在 ip_version == 4 时
        整形——今天 cn_isp 的 v6 走基类 _query6 不整形,为守行为不变这个
        不对称照旧保留;若未来接入 v6,需镜像下方 dict 加工形状。"""
        if ip_version != 4:
            return raw if raw is not None else {}
        node = representative_record(raw)
        if node is None:
            return {}
        return {
            "country_code": node["country_code"],
            "is_isp": node["country_code"] == "CN",   # D6: HK/MO/TW rows aren't ISPs
            "carrier": node["isp"],
            "ip_range": node["_net"],
        }

    def _data_files(self) -> list[Path]:
        # #465 卡16:目录型源只声明数据文件清单(isp/ 下 _ISP_FILES 各
        # .txt;self._path 也指到 _isp_dir),新鲜度算法统一走基类
        # health() → _freshness(本类旧 health() 覆写与基类算法逐字段
        # 等价,已删;工单验收含改前改后 health() 逐字段比对)。
        return [self._isp_dir / f"{isp}.txt" for isp in _ISP_FILES]
