"""NetAPI honeypot attacker feed — Source subclass (JSON Lines, per-row
multi-family classification).

NetAPI (netapi.com) runs its own honeypot sensors and publishes the IPv4
addresses that attacked them in the last 48 hours: an address is listed by a
real attack (password guessing, exploit attempt, malware download, form spam;
plain port scans and research scanners confirmed by reverse DNS never qualify)
and leaves the list 48 hours after its last attack. Shared platform addresses
(Cloudflare proxy and egress ranges and similar) are whitelisted upstream.
Rebuilt every hour (:30 UTC). No key. Data license CC BY 4.0, attribution:
"NetAPI (https://netapi.com/compromised-ips/)".

Faces: the plain list ``/api2/netapi-compromised-ips.txt`` and the CSV face
carry the same addresses; only the JSON Lines face is harvested because it is
the only one that names the family of each attack type (the classification
axis below). One object per address:

    {"ip", "category" (A malware / B password guessing / C exploit /
     D form spam), "top_threat", "first_seen", "last_seen", "country", "asn",
     "as_name", "sensors",
     "threats": [{"type", "name", "family", "cve", "mitre", "first", "last",
                  "days"}]}

``family`` is a closed upstream vocabulary mapped via ``NETAPI_FAMILY_MAP``;
attack types are GROUPED by derived canonical type: one ``Evidence`` per
distinct type, each carrying ``native_categories`` = its raw attack-type slugs
(mirage_feed / reportedip pattern). ``NETAPI_TYPE_OVERRIDES`` refines single
types whose family is broader than the type (``malware-host`` = a payload
server, not an infected drone).

Field routing: ``first_seen`` / ``last_seen`` of each Evidence = earliest
``first`` / latest ``last`` of the attack types in its group, compared by
PARSED ISO time (upstream mixes second-less and full-second formats; string
order ≠ time order) while echoing the selected row's original string;
``country`` / ``asn`` / ``as_name`` into their slots (occasionally null
upstream → omitted; sample 2026-12-11, 33,228 rows); ``cves`` (non-null
``cve`` of the group), ``attack`` (union of ``mitre`` of the group),
``sensors``, ``category`` and ``top_threat`` ride in ``extra``.

``infra_noise_filter = True`` (#531: new sources declare it on).
"""
import ipaddress as _ipa
import json
import logging
import os as _os
from datetime import datetime

from .._source_base import Source
from .._evidence import Evidence
from .._classification import normalize
from ._base import DEFAULT_USER_AGENT
from ._download import CancelledError, download_file

logger = logging.getLogger(__name__)


def _ts(s: str):
    """Parse an ISO timestamp (``Z`` suffix → ``+00:00`` first); None if it
    does not parse (#1060 review: upstream mixes formats, so raw strings are
    compared only as a fallback, never trusted as time order)."""
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def _first_last(values: list[str]) -> tuple[str, str]:
    """Earliest / latest of a group's timestamps, BY PARSED TIME, echoing the
    selected entry's original string (format follows upstream). Strings whose
    ISO parse fails are ignored for selection; when nothing parses (or a
    naive/aware mix is not comparable) fall back to plain string min/max —
    宁少算: a wrong-by-parse ordering is worse than the old string behavior."""
    timed = [(t, v) for v in values if (t := _ts(v)) is not None]
    if timed:
        try:
            return (min(timed, key=lambda tv: tv[0])[1],
                    max(timed, key=lambda tv: tv[0])[1])
        except TypeError:            # naive/aware mix not comparable
            pass
    return min(values), max(values)


# NetAPI attack-type family → IntelMQ. The upstream family vocabulary is a
# closed set of 8 values (honeypot threat catalogue, 2026-12-11); 7 of them
# occur in the live 48-hour list (service-scan never lists an address).
NETAPI_FAMILY_MAP = {
    "credential-attack": "brute-force",   # SSH/RDP/VNC/DB/VPN/web-login
                                          # password guessing (T1110)
    "service-exploit": "exploit",         # ms17-010, redis/docker/adb abuse,
                                          # activemq/weblogic RCE (T1190/T1210)
    "web-exploit": "exploit",             # web RCE, traversal, injection (T1190)
    "malware": "infected-system",         # the attacking host pulls/drops
                                          # malware (mirai loaders, droppers;
                                          # mirage_feed "mirai-like" precedent)
    "secret-hunting": "scanner",          # probing for .env, git, cloud keys,
                                          # admin panels (T1595.003/T1552)
    "post-login": "other",                # commands after a guessed login
                                          # (shell recon, key implant, tunnel);
                                          # mirage_feed "shell-commands" → other
    "spam": "spam",                       # contact/comment form spam
    "service-scan": "scanner",            # port/service scans (not listed
                                          # upstream; kept for completeness)
}

# Single attack types whose own meaning is narrower than their family.
NETAPI_TYPE_OVERRIDES = {
    "malware-host": "malware-distribution",   # payload server named in an
                                              # attack, not an infected drone
}


def _canonical(threat: dict) -> str:
    slug = (threat.get("type") or "").strip()
    if slug in NETAPI_TYPE_OVERRIDES:
        return NETAPI_TYPE_OVERRIDES[slug]
    return normalize((threat.get("family") or "").strip(), NETAPI_FAMILY_MAP)


class NetapiSource(Source):
    name = "netapi"
    category = "threat"
    url = "https://netapi.com/api2/?method=compromised&dataset_type=ip&format=jsonl"
    filename = "netapi.jsonl"
    fields = ("is_malicious",)
    classification_type = "other"   # default; overridden per-row in harvest
    verdict = "malicious"
    stale_days = 1                  # rebuilt hourly, 48-hour listing window
    reliability = 0.60              # single-operator honeypot fleet; an address
                                    # can be listed on one sensor's observation
                                    # (siberkapan / honeypot_fyi 0.60 tier;
                                    # mirage_feed 0.65 requires ≥3 sensors)
    authoritative_for = ()
    provenance_tier = "A"           # first-party honeypot feed (S21)
    honeypot_methodology = True     # honeypot fleet (S33)
    infra_noise_filter = True       # #531: new sources declare it on

    def download(self, token=None) -> None:
        """Scratch-then-commit download with a 200-OK error-page guard
        (honeypot_fyi precedent, #1060 review; consequences per #1164:
        the zero-records guard keeps the old epoch, but the raw data file is
        overwritten at download time, every later rebuild keeps failing, and
        ``health()`` reports fresh — the pre-#1164 base only rejected blank
        bodies). Download lands on
        ``<self._path>.dl``; liveness probe = scan until the first line that
        parses as a JSON object with a valid IPv4 ``ip`` (full validation is
        rebuild's business — the guard only proves the payload is this feed,
        not an error page); zero valid rows → RuntimeError with the existing
        data file byte-untouched (证据永不灭失). UA = base DEFAULT_USER_AGENT.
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
                    ip = str(row.get("ip") or "").strip()
                    try:
                        if _ipa.ip_address(ip).version == 4:
                            break
                    except ValueError:
                        continue
                else:
                    raise RuntimeError(
                        f"{self.name}: no valid JSON rows in response "
                        "(likely a 200-OK error page; existing data file kept)")
            _os.replace(scratch, self._path)
            logger.info(f"Downloaded {self.name}")
        except CancelledError:           # 取消不折进异常清洗(#1023 threatbook_aiagent
            scratch.unlink(missing_ok=True)   # 判例):原样上抛、清 scratch,旧文件不动
            raise
        finally:
            scratch.unlink(missing_ok=True)

    def harvest(self):
        """Yield (ip, Evidence) per row, one Evidence per distinct canonical
        type of its attack types. Bare IPv4 addresses only."""
        with open(self._path, "r", encoding="utf-8") as f:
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
                ip = str(row.get("ip") or "").strip()
                try:
                    if _ipa.ip_address(ip).version != 4:
                        continue          # the feed is IPv4-only today
                except ValueError:
                    continue
                threats = [t for t in (row.get("threats") or []) if isinstance(t, dict)]
                groups: dict[str, list[dict]] = {}
                for t in threats:
                    if (t.get("type") or "").strip():
                        groups.setdefault(_canonical(t), []).append(t)
                if not groups:
                    groups = {"blacklist": []}   # no attack type → undifferentiated
                                                 # sensor accusation (siberkapan)
                asn_raw = row.get("asn")
                asn = asn_raw if isinstance(asn_raw, int) and asn_raw > 0 else None
                country = str(row.get("country") or "").strip()
                as_name = str(row.get("as_name") or "").strip()
                shared_extra: dict = {}
                sensors = row.get("sensors")
                if isinstance(sensors, int):
                    shared_extra["sensors"] = sensors
                cat = str(row.get("category") or "").strip()
                if cat:
                    shared_extra["category"] = cat
                top = str(row.get("top_threat") or "").strip()
                if top:
                    shared_extra["top_threat"] = top
                for ctype, group in groups.items():
                    seen: set[str] = set()
                    natives = [s for s in ((t.get("type") or "").strip() for t in group)
                               if not (s in seen or seen.add(s))]
                    firsts = [t["first"] for t in group if isinstance(t.get("first"), str) and t["first"]]
                    lasts = [t["last"] for t in group if isinstance(t.get("last"), str) and t["last"]]
                    if firsts:
                        first_seen = _first_last(firsts)[0]
                    else:
                        first_seen = row.get("first_seen") or None
                    if lasts:
                        last_seen = _first_last(lasts)[1]
                    else:
                        last_seen = row.get("last_seen") or None
                    extra = dict(shared_extra)
                    cves = sorted({t["cve"] for t in group if isinstance(t.get("cve"), str) and t["cve"]})
                    if cves:
                        extra["cves"] = cves
                    attack = sorted({m for t in group for m in (t.get("mitre") or [])
                                     if isinstance(m, str) and m})
                    if attack:
                        extra["attack"] = attack
                    yield ip, Evidence(
                        classification_type=ctype,
                        verdict="malicious",
                        first_seen=first_seen,
                        last_seen=last_seen,
                        country_code=country or None,
                        asn=asn,
                        as_name=as_name or None,
                        native_categories=natives,
                        extra=extra,
                    )
