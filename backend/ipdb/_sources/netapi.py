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
``first`` / latest ``last`` of the attack types in its group (decay reads
first_seen); ``country`` / ``asn`` / ``as_name`` into their slots (null in
about 0.3% of rows → omitted); ``cves`` (non-null ``cve`` of the group),
``attack`` (union of ``mitre`` of the group), ``sensors``, ``category`` and
``top_threat`` ride in ``extra``.

``infra_noise_filter = True`` (#531: new sources declare it on).
"""
import ipaddress as _ipa
import json
import logging

from .._source_base import Source
from .._evidence import Evidence
from .._classification import normalize

logger = logging.getLogger(__name__)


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
                    first_seen = min(firsts) if firsts else (row.get("first_seen") or None)
                    last_seen = max(lasts) if lasts else (row.get("last_seen") or None)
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
