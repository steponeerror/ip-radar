"""NetAPI compromised-domains feed — Source subclass (JSON Lines, domain
rows only; the first zero-IP-row source, #1069).

NetAPI (netapi.com) publishes the domains observed in its compromised-URL
dataset: refreshed daily (~01:35 GMT upstream last-modified; ``last_seen``
only spans the most recent three days in the 2026-12-11 sample). No key.
Data license CC BY 4.0, attribution: "NetAPI (https://netapi.com/
compromised-urls/)" — the manual's source table row carries the required
display link (same placement as the netapi IP face).

One JSON object per line:

    {"domain", "threat_type", "evidence", "first_seen", "last_seen"}

``threat_type`` is treated as a closed upstream set of three values
(sample 2026-12-11, 288,380 rows, 0 bad): ``cert-polska`` → phishing /
malicious, ``sinkhole-ns`` → c2-server / malicious (row tag ``sinkhole``;
the only class NetAPI itself observes via its sinkhole infrastructure),
``related-phishing`` → phishing / suspicious (association only, not a
first-party accusation). An unseen ``threat_type`` SKIPS the row, counts
it, and WARNINGs once per unseen value (宁少算 — no ``other`` landing,
main-session ruling 2026-12-11; the owner set no per-row policy at
kickoff — fix task §一.4, 2026-12-12).

This source has NO IP rows: ``ip_rows=False`` + ``has_keys=True`` (the
``__init_subclass__`` guard requires the pair). ``harvest()`` yields
nothing — the evidence lives in the key store built by ``harvest_keys()``
(one ``(domain, Evidence)`` per line, no pre-merge: one row = one key-store
record, duplicate domains are separate evidence rows by design). The
``evidence`` field rides in ``extra`` (it may be JSON null upstream —
131,673 cert-polska rows in the sample — only stored when non-empty).

``infra_noise_filter = False``: the switch filters shared-infrastructure
addresses among IP evidence; this source has no IP rows, so there is
nothing to filter.
"""
import json
import logging
import os as _os
from collections import Counter

from .._source_base import Source
from .._evidence import Evidence
from .._keys import normalize_domain
from ._base import DEFAULT_USER_AGENT
from ._download import CancelledError, download_file

logger = logging.getLogger(__name__)

# NetAPI threat_type → IntelMQ classification.type (categories only; the
# verdict refinement "related-phishing → suspicious" stays in the source —
# declared-map homes require values inside the controlled vocabulary).
NETAPI_DOMAINS_TYPE_MAP = {
    "cert-polska": "phishing",
    "sinkhole-ns": "c2-server",
    "related-phishing": "phishing",
}


class NetapiDomainsSource(Source):
    name = "netapi_domains"
    category = "threat"
    url = "https://netapi.com/api2/?method=compromised&dataset_type=url&format=jsonl"
    filename = "netapi_domains.jsonl"
    fields = ("is_malicious",)
    classification_type = "c2-server"   # class-level default; overridden per-row
    verdict = "malicious"
    stale_days = 1                      # daily upstream (~01:35 GMT); 2 would
    # #1169:上游每天约 01:35 GMT 发布一次,声明刷新周期后一天只刷一次
    refresh_period_h = 24
                                        # mean 48h refresh (_scheduler._period_of)
    reliability = 0.65                  # between netapi IP face 0.60 and
                                        # threatfox 0.85 (owner gave the
                                        # 0.60–0.70 range at kickoff 2026-12-11;
                                        # midpoint chosen by main session)
    has_keys = True
    ip_rows = False                     # first genuine zero-IP-row source
    # 与 IP 面的 netapi 同一发布者(NetAPI,#1069 立项裁决):评估侧同
    # 运营方分组靠这行保住那一对(#1059)。
    publisher = "netapi"
    authoritative_for = ()
    provenance_tier = "B"               # mixed source (review P1-2): sinkhole-ns
                                        # is NetAPI's own sinkhole observation,
                                        # cert-polska is a republication of CERT
                                        # Poland, related-phishing is association
                                        # inference — 45.7% of the sample is
                                        # republication, so the whole source sits
                                        # at B (same tier as voipbl /
                                        # maltrail_mass_scanner in
                                        # TIER_PRECEDENTS). Row-level provenance
                                        # survives in native_categories and
                                        # extra.threat_type.
    honeypot_methodology = False        # only sinkhole-ns is NetAPI's own
                                        # sinkhole; cert-polska / related-phishing
                                        # are external reports — a whole-source
                                        # True would misattribute them
    infra_noise_filter = False          # no IP rows → nothing to filter (see
                                        # module docstring)

    def download(self, token=None) -> None:
        """Scratch-then-commit download with a 200-OK error-page guard
        (netapi IP face #1060 shape): download lands on ``<self._path>.dl``;
        liveness probe = scan until the first line that parses as a JSON
        object whose ``domain`` survives ``normalize_domain`` (full
        validation is harvest's business); zero valid rows → RuntimeError
        with the existing data file byte-untouched (证据永不灭失).
        UA = base DEFAULT_USER_AGENT.
        """
        self._data_dir.mkdir(parents=True, exist_ok=True)
        logger.info(f"Downloading {self.name}...")
        scratch = self._path.with_name(self._path.name + ".dl")
        try:
            download_file(self.url, scratch, token=token,
                          headers={"User-Agent": DEFAULT_USER_AGENT})
            with open(scratch, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(row, dict):
                        continue
                    if normalize_domain(str(row.get("domain") or "")) is not None:
                        break
                else:
                    raise RuntimeError(
                        f"{self.name}: no valid JSON rows in response "
                        "(likely a 200-OK error page; existing data file kept)")
            _os.replace(scratch, self._path)
            logger.info(f"Downloaded {self.name}")
        # 没有 except Exception:守卫抛的 RuntimeError 原样上抛(证据
        # 永不灭失,旧文件不动);取消(CancelledError)同样原样上抛、不折进
        # 异常清洗(#1023 threatbook_aiagent 判例,netapi 同款)。
        finally:
            scratch.unlink(missing_ok=True)   # .dl 残渣由 finally 统一清

    def harvest(self):
        """No IP rows: this source only carries domain keys (ip_rows=False,
        #1069). Evidence reaches the query path exclusively through
        ``harvest_keys()`` — see there."""
        return iter(())

    def _row_evidence(self, row: dict, ctype: str, threat_type: str) -> Evidence:
        """一行 → Evidence(categories/verdict/tags/extra 的唯一定义点)。
        日期只有非空字符串才写、否则 None(评审 P2-2:上游 JSON 里日期
        字段可能是整数或别的形状,原样直写会在 parse_ts 处炸;写法同
        netapi.py 的 asn 守卫),字符串仍原样入库 YYYY-MM-DD(parse_ts
        按当天零点算;时间衰减取 first/last 较晚者);``evidence`` 只收
        字符串、去首尾空白、非空才入 extra(评审 P2-4:整数等形状不发明
        空串,to_dict 本就丢空值)。"""
        fs_raw = row.get("first_seen")
        ls_raw = row.get("last_seen")
        ev_raw = row.get("evidence")
        ev_str = ev_raw.strip() if isinstance(ev_raw, str) else ""
        return Evidence(
            classification_type=ctype,
            verdict="suspicious" if threat_type == "related-phishing"
                    else "malicious",
            first_seen=fs_raw if isinstance(fs_raw, str) and fs_raw.strip()
                      else None,
            last_seen=ls_raw if isinstance(ls_raw, str) and ls_raw.strip()
                      else None,
            native_categories=[threat_type],
            tags=["sinkhole"] if threat_type == "sinkhole-ns" else [],
            extra={"threat_type": threat_type,
                   **({"evidence": ev_str} if ev_str else {})},
        )

    def harvest_keys(self):
        """每行产 (规范域名, Evidence),一行一个库键(不预合并:同一域名
        多行 = 多条证据,stage_keys 口径)。坏行(非 dict / JSON 坏行 /
        缺 domain / domain 被归一函数拒收)与未见过 threat_type 的行一律
        计数跳过、不抛异常 —— 收集证据索引先于 IP 重建跑
        (_strkeys.rebuild_with_keys),这里一抛整轮刷新跟着失败。
        跑完发一条聚合 INFO(行数 / 接受 / 拒绝 / 前三名原因),
        urlhaus / threatfox 同款。"""
        reasons: Counter[str] = Counter()
        warned_types: set[str] = set()
        rows = accepted = 0
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rows += 1
                try:
                    row = json.loads(line)
                except ValueError:
                    reasons["bad-json"] += 1
                    continue
                if not isinstance(row, dict):
                    reasons["not-object"] += 1
                    continue
                threat_type = str(row.get("threat_type") or "").strip()
                ctype = NETAPI_DOMAINS_TYPE_MAP.get(threat_type)
                if ctype is None:
                    # 没见过的 threat_type:整行跳过 + 每个取值 WARNING 一次
                    # (宁少算,主会话裁定 2026-12-11;不落到 other)
                    reasons[f"threat_type:{threat_type or 'empty'}"] += 1
                    if threat_type not in warned_types:
                        warned_types.add(threat_type)
                        logger.warning(
                            "%s: unseen threat_type %r — row skipped "
                            "(closed-set mapping, 宁少算)",
                            self.name, threat_type)
                    continue
                domain = normalize_domain(str(row.get("domain") or ""))
                if domain is None:
                    reasons["domain-rejected"] += 1
                    continue
                accepted += 1
                yield domain, self._row_evidence(row, ctype, threat_type)
        logger.info(
            "netapi_domains keys harvest: rows=%d accepted=%d rejected=%d "
            "top=%s", rows, accepted, rows - accepted,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
