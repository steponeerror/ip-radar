"""#1153: STIX 导出 Identity 段顺序不得随进程哈希种子漂。

根因:_stix_export.py 两个导出函数把源名收进 seen_sources set 后按 set
迭代序建 Identity,str set 迭代序随 PYTHONHASHSEED 变(#1062 同类)。
修法口径:建 Identity 前 sorted(码点序),先例 test_sources_order_1062.py。
"""

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2]

_PROBE = textwrap.dedent("""
    import json
    from ipdb._stix_export import to_stix_bundle, to_stix_bundle_for_key
    from ipdb._types import (
        LookupResult, MergedField, ClassificationAssessment, SourceAttribution,
    )

    lr = LookupResult(
        ip="8.8.8.8",
        country=MergedField("US", 85, "voting", [
            SourceAttribution("src-d", "US", 0.95, False),
        ]),
        city=MergedField("N/A", 0, "voting", []),
        asn=MergedField(15169, 85, "voting", [
            SourceAttribution("src-c", 15169, 0.90, False),
        ]),
        as_name=MergedField("Google", 50, "authority", [
            SourceAttribution("src-a", "Google", 0.95, False),
        ]),
        ip_range=MergedField("8.8.8.0/24", 50, "specificity", [
            SourceAttribution("src-e", "8.8.8.0/24", 0.95, False),
        ]),
        is_isp=False,
        classifications={
            "c2-server": ClassificationAssessment(
                "c2-server", "malicious", False, 0, "corroboration", [],
                corroborated=False),
        },
    )
    ip_bundle = to_stix_bundle(lr)
    key_result = {
        "classifications": {
            "c2-server": {
                "verdict": "benign",
                "details": [],
                "sources": [
                    {"source": n, "value": "x", "reliability": 0.9,
                     "first_seen": None, "last_seen": None,
                     "malware_name": None, "confidence": None,
                     "comment": None, "tags": None, "reporter_count": None,
                     "extra": None, "native_categories": None}
                    for n in ["src-d", "src-c", "src-a", "src-e", "src-b"]
                ],
            },
        },
    }
    key_bundle = to_stix_bundle_for_key("domain", "example.com", key_result, [])
    def names(bundle):
        return [o["name"] for o in bundle["objects"]
                if o.get("type") == "identity"]
    print(json.dumps([names(ip_bundle), names(key_bundle)]))
""")


def _identity_names_under_seed(seed: str) -> tuple[list[str], list[str]]:
    env = dict(os.environ)
    env["PYTHONHASHSEED"] = seed
    out = subprocess.run(
        [sys.executable, "-c", _PROBE], cwd=BACKEND_DIR, env=env,
        check=True, capture_output=True, text=True, timeout=120)
    return tuple(json.loads(out.stdout.strip()))  # type: ignore[return-value]


def test_stix_identity_order_stable_across_hash_seeds():
    names0 = _identity_names_under_seed("0")
    names1 = _identity_names_under_seed("1")
    assert names0 == names1
    for names in names0:
        assert names == sorted(names)
