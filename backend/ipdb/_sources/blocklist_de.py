"""Blocklist.de 多子列表源 — firehol 式目录 + 攻击类型归属。

订阅 10 个攻击类型子列表 + all.txt 兜底（第 11 个列表，blacklist 兜底分类、
优先级最低）。实测 all.txt ≠ 子列表并集（约 ±0.1% 漂移：26 IP 只在 all.txt、
140 IP 只在子列表），双订阅保证零丢失。同 IP 命中多列表时按
brute-force > infected-system > spam > scanner > blacklist 裁决 classification_type，
全部认领子列表名保留在 native_categories。
"""
import logging
import os
import shutil
from collections.abc import Iterator
from pathlib import Path

from ._base import DEFAULT_USER_AGENT, IpListSource, error_tail
from ._download import download_file, CancelToken, CancelledError

_BASE_URL = "https://lists.blocklist.de/lists"

logger = logging.getLogger(__name__)

# blocklist_de 子列表文件名 -> IntelMQ（2026-08-15 已激活，键=子列表文件名）。
# 源按文件名分发到对应 attack-type（ssh/bruteforcelogin/ftp/imap/sip/mail →
# brute-force；mail = attacks on Mail/Postfix，攻击邮件服务的攻击者，与
# ssh 同族，2026-09-05 修正——曾误归 spam；bots = IRC/论坛/wiki 灌水（上游
# 原文 "spammed on IRC, open forums, wikis"），同日修正——曾误归 botnet；
# ircbot → infected-system(P1 2026-09-05 迁自方言 botnet,IntelMQ
# 官方即此型:IRC bot 受害主机 = 已感染 drone,非 C2);
# apache → scanner。strongips/all 无类型信息，不进表，由源代码兜底
# blacklist（见 Task 6 实现）。对照：IntelMQ 官方 parser 对攻击类子列表
# 一律归 ids-alert（告警来源标签），我们按行为语义化，分歧有意为之。
BLOCKLIST_DE_MAP = {
    "ssh": "brute-force",
    "bruteforcelogin": "brute-force",
    "ftp": "brute-force",
    "imap": "brute-force",
    "sip": "brute-force",
    "mail": "brute-force",
    "bots": "spam",
    "ircbot": "infected-system",
    "apache": "scanner",
}

# 迭代序即 native_categories 的记录序；all.txt 放最后（优先级最低的兜底）
_LISTS = ["mail", "ssh", "bruteforcelogin", "ftp", "imap", "sip",
          "bots", "ircbot", "apache", "strongips", "all"]

_PRIORITY = {"brute-force": 0, "infected-system": 1, "spam": 2, "scanner": 3, "blacklist": 4}


class BlocklistDeSource(IpListSource):
    name = "blocklist_de"
    # #1622 数据许可声明(上游无数据许可声明入档(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "Blocklist.de", "url": "https://www.blocklist.de"}
    category = "threat"
    url = ""  # unused — custom download() handles multiple URLs
    url_exempt = True  # #253:url 有意空串(多端点走 _BASE_URL),护栏豁免
    filename = "blocklist_de"  # directory name
    fields = ("is_malicious",)
    classification_type = "blacklist"   # 兜底（无映射子列表 / all.txt）
    verdict = "malicious"
    stale_days = 1
    reliability = 0.65
    authoritative_for = ()
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)

    def __init__(self, data_dir: Path, selected_lists: list[str] | None = None):
        self._lists = selected_lists or list(_LISTS)
        super().__init__(data_dir=data_dir)
        self._path = data_dir / "blocklist_de"  # directory, not file
        self._files = [self._path / f"{name}.txt" for name in self._lists]

    @property
    def download_host(self) -> str | None:
        return "lists.blocklist.de"

    def _cleanup_legacy(self) -> None:
        """删除旧单文件时代的 blocklist_de.txt 及其 LMDB sidecar。

        sidecar 形态两种：LMDB epoch 目录（blocklist_de.txt.lmdb.N/）用
        rmtree；ptr/count/cov 等文件形态 sidecar 用 unlink。"""
        legacy = self._path.parent / "blocklist_de.txt"
        legacy.unlink(missing_ok=True)
        for side in self._path.parent.glob("blocklist_de.txt.lmdb.*"):
            if side.is_dir():
                shutil.rmtree(side, ignore_errors=True)
            else:
                side.unlink(missing_ok=True)

    def download(self, token: CancelToken | None = None) -> None:
        """两阶段批量下载，词汇正源 GLOSSARY「合法空」/「活性锚」(判例
        ircbot 2026-10-15):

        阶段一逐列表抓到 `<name>.txt.dl` scratch;阶段二锚门裁决后才统一
        os.replace 落地(空文件照落)。bare-IP 列表无头部格式，HTTP 200 +
        空 body = 发布方声明「当前无此类条目」(合法空)：落 0 字节文件，
        下一 epoch 出清该列表条目，不计失败。firehol 是头部化 netset，
        空文件无头即坏，其同款非空守卫语义本对，故不改。

        活性锚 = all.txt 聚合(出版方存活证明)：锚空(200 空)或锚挂
        (404/超时) → 本轮零替换、旧文件全保留(fail-closed，防灾难性
        全空清库)，"all" 记真失败走部分失败梯经告警暴露，不 raise;
        抓取异常的子列表同理保留旧文件并记名 last_partial_failure。
        len(failed) == len(self._lists) 仍 raise(防空 rebuild 清库)。"""
        self._path.mkdir(parents=True, exist_ok=True)
        self._cleanup_legacy()
        landed: list[tuple[Path, Path]] = []   # (scratch, dest) 待锚门裁决
        failed: list[str] = []                 # 仅抓取异常(cancel 直 raise)
        errors: dict[str, str] = {}   # #880 修批 P2-1:家名 → 错误尾摘(同轮语义)
        try:
            for list_name in self._lists:
                if token is not None and token.is_cancelled():
                    raise CancelledError(f"{self.name} download cancelled")
                url = f"{_BASE_URL}/{list_name}.txt"
                dest = self._path / f"{list_name}.txt"
                scratch = dest.with_name(dest.name + ".dl")
                logger.info(f"Downloading blocklist_de/{list_name}...")
                try:
                    download_file(url, scratch, token=token,
                                  headers={"User-Agent": DEFAULT_USER_AGENT})
                    # #1931 下载期守卫(#1925 同一把尺):scratch 非空但
                    # 数据行不全为 IP/网段 = 200-OK 报错页,这份按「抓取
                    # 失败」走下面的 except 分支(记 failed/errors、删
                    # scratch、旧列表文件保留);锚 all.txt 是垃圾同此。
                    # 合法空(0 字节)语义不动。无开关。
                    raw = scratch.read_bytes()
                    if raw.strip():
                        # #1956(review-1955 P1-1 盘点):单列表只有注释
                        # 行 = 这一份抓取失败(走 except 记 failed/errors、
                        # 旧文件保留、不进 landed):守卫对纯注释零词即过,
                        # 这里在同一个惰性通道里数非纯注释词,一遍扫完,
                        # 与基类 download 的零条目判(#1951 回修)同一把尺
                        # _pure_comment_line。合法空(0 字节)语义不动。
                        # 无开关。
                        from ._base import (
                            _ip_list_tokens, _pure_comment_line,
                            _reject_non_ip_tokens)

                        def _guard_tokens(text):
                            seen_data = 0
                            for t in _ip_list_tokens(text):
                                if not _pure_comment_line(t):
                                    seen_data += 1
                                yield t
                            if not seen_data:
                                raise RuntimeError(
                                    f"{self.name}/{list_name}: no entries "
                                    "parsed; likely an error page, existing "
                                    "data file kept")
                        _reject_non_ip_tokens(
                            f"{self.name}/{list_name}",
                            _guard_tokens(raw.decode(errors="ignore")))
                    landed.append((scratch, dest))
                except Exception as e:
                    failed.append(list_name)
                    errors[list_name] = error_tail(e)   # #880 修批 P2-1
                    logger.warning(
                        f"Failed to download blocklist_de/{list_name}: {e} "
                        f"— keeping existing file")
                    scratch.unlink(missing_ok=True)
            anchor = self._path / "all.txt.dl"
            anchor_empty = any(s == anchor for s, _ in landed) and \
                not anchor.read_bytes().strip()
            if "all" in failed or anchor_empty:
                for scratch, _ in landed:
                    scratch.unlink(missing_ok=True)
                if "all" not in failed:
                    failed.append("all")
                logger.warning(
                    "blocklist_de liveness anchor (all.txt) broken — "
                    "replacing nothing this cycle (fail-closed)")
            else:
                for scratch, dest in landed:
                    os.replace(scratch, dest)    # 合法空 0 字节照落
        except CancelledError:
            for scratch, _ in landed:            # 已抓未裁决 scratch 不得残留
                scratch.unlink(missing_ok=True)
            raise
        # #880 修批 P2-1:锚门补记的伪家名「all」不进尾摘映射(无真实错误
        # 文本可记;记了会在告警文案里充当真家名)——只有逐列表 except 里的
        # 真实抓取异常才带尾摘;「all」沿 last_partial_failure 只报名。
        self.last_partial_failure = failed
        self.last_partial_errors = errors   # 同轮覆写(#880 修批 P2-1)
        if len(failed) == len(self._lists):
            raise RuntimeError(
                f"all blocklist_de lists failed to download: {self._lists}")

    def _member_rows(self) -> Iterator[tuple[str, str, str]]:
        """行级成员流:(网段串, classification_type, 列表名)(#1672,
        design-1506 §5.2):原 rebuild 读循环逐字抽出(ip_network → 噪声
        闸),rebuild 消费它做优先级裁决与累积;member_networks 投影网段
        串。噪声闸记账(gate.flush)挂在生成器 finally(同 #1670 基类
        抽法)。"""
        import ipaddress as _ipa
        from ._rebuild_tail import InfraNoiseGate
        gate = InfraNoiseGate(self.name, self.infra_noise_filter)
        try:
            for list_name in self._lists:
                p = self._path / f"{list_name}.txt"
                if not p.exists():
                    continue
                cls = BLOCKLIST_DE_MAP.get(list_name, "blacklist")
                with open(p, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        try:
                            parsed = _ipa.ip_network(line, strict=False)
                        except (ValueError, _ipa.AddressValueError,
                                _ipa.NetmaskValueError):
                            continue
                        # 载入期基础设施过滤(#183/#291;#567 覆写 rebuild 接线)
                        if gate.blocks(parsed):
                            continue
                        yield str(parsed), cls, list_name
        finally:
            gate.flush()   # 排除留痕(#183;B/C 车道同位:提交前)

    def member_networks(self) -> Iterator[str]:
        """成员网段生成器(#1672,design-1506 §5.2):_member_rows 的
        网段串投影(跨列表重复行按文件序重复出现);rebuild 与采样共用
        同一份「谁是成员」事实。"""
        for net_str, _cls, _list_name in self._member_rows():
            yield net_str

    def rebuild(self, progress=None) -> int:
        """重建 LMDB(唯一重建入口)。多列表累积:同 CIDR 按优先级裁决
        classification_type,全部认领列表名进 native_categories。

        #1672:读循环收进 _member_rows()(经 member_networks 同一底);
        本方法只剩优先级裁决、累积与提交。"""
        from ._lmdb import commit_dual_family, raw_signature
        from ._rebuild_tail import covered_counts
        from .._evidence import Evidence
        if not self._path.exists():
            return 0
        # #675 返工必改 1:本源先把清单文件全读进内存再调提交,签名一取
        # 若留在 rebuild_lmdb 入口就发生在读完之后,读窗口守卫看不见;
        # 在读循环之前预取签名经 raw_sig0 传下去,窗口从读之前起算。
        raw_sig0 = raw_signature(self._path, self._data_files)

        # cidr -> {"classification_type": ..., "native_categories": [...]}
        acc: dict[str, dict] = {}
        for net, cls, list_name in self._member_rows():
            if net in acc:
                cur = acc[net]
                if _PRIORITY[cls] < _PRIORITY[cur["classification_type"]]:
                    cur["classification_type"] = cls
                if list_name not in cur["native_categories"]:
                    cur["native_categories"].append(list_name)
            else:
                acc[net] = {"classification_type": cls,
                            "native_categories": [list_name]}

        records = [
            (cidr, [Evidence(
                classification_type=info["classification_type"],
                verdict=self.verdict,
                reliability=self.reliability,
                native_categories=info["native_categories"],
            ).to_dict()])
            for cidr, info in acc.items()
        ]

        cov4, cov6 = covered_counts(acc)
        return commit_dual_family(
            self, records, cov4=cov4, cov6=cov6, progress=progress,
            raw_sig0=raw_sig0)   # #675 返工必改 1:读前预取签名透传

    def _data_files(self) -> list[Path]:
        # #465 卡16:目录型源只声明数据文件清单,新鲜度算法统一走基类
        # health() → _freshness(本类旧 health() 覆写与基类算法逐字段
        # 等价,已删;工单验收含改前改后 health() 逐字段比对)。
        return list(self._files)
