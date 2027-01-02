---
name: add-intel-source
description: Use when the user wants to **implement a specific, already-chosen intelligence source by name** — e.g. "add AbuseIPDB", "integrate Shodan", "wire up ThreatBook / GreyNoise / URLscan", "add this blocklist / STIX / CSV feed", "how do I add a source", or references the source registry. The source is identified. NOT for discovering/shortlisting candidates before deciding (use discover-intel-sources), nor for adding without a specific source in mind, optimizing the existing pool, or running the full discover→add→evaluate lifecycle (use manage-intel-source).
---

# Adding an Intelligence Source to ip-lookup-tool

This skill encodes the established pattern for plugging a new data source into the
backend, so every source behaves the same way the registry, fusion, and tests
expect. The pattern already exists — plain IP lists and fixed-column CSVs as declaration files in `backend/ipdb/sources.d/`, everything else as Python sources in `backend/ipdb/_sources/` — follow it, don't invent.

Everything here is grounded in the base classes, the registry, the Evidence
contract, and the merge maps — read them alongside this skill when implementing:

- `backend/ipdb/_sources/_base.py` + `backend/ipdb/_source_base.py` — the two
  base-class files. **Two different files** (simple bases vs the unified
  `Source`). Don't trust any written class list — enumerate live:
  `grep "^class" backend/ipdb/_sources/_base.py backend/ipdb/_source_base.py`
  and `grep "def " <file>` for overridable hooks.
- `backend/ipdb/_evidence.py` — the `Evidence` record, the tier sets (`CORE_FIELDS` / `SCALAR_SLOTS` / `RICH_SLOTS` / `ASSET_SLOTS` / `ALL_KNOWN`), and `route_record()` (the query-path router).
- `backend/ipdb/_registry.py` — auto-discovery + the `SOURCE_CATEGORIES` dict (**derived** from each source's `category` attr at startup — don't edit it).
- `backend/ipdb/_merge.py` — fusion + `SOURCE_RELIABILITY` / `AUTHORITATIVE_SOURCES` (**derived** from each source's `reliability` / `authoritative_for` attrs — don't edit them).
- `backend/ipdb/_classification.py` — the controlled vocabulary + the `normalize()` lanes. Per-source `_MAP`s live in their **own source modules** (declaration surface, #409 2026-11-22).
- `backend/ipdb/_validate.py` — load-time validator (classification_type + `field_map` checks).
- `backend/ipdb/_declarations.py` — the declaration compiler behind Route A (`python -m ipdb._declarations` with `--validate` / `--draft` / `--expect-for`); the field vocabulary and the annotated examples live in `backend/ipdb/sources.d/README.md`.

## The 5-minute mental model

1. **A new source starts as a declaration file; Python is the fallback.** Pick
   the route by the shape of the feed, in the order of the table below — the
   first YES decides:
   - **Route A — declaration file (no code). This is the default.** A
     zero-logic IP/CIDR list or a fixed-column CSV (same cells per row, same
     column meanings), fetched with a plain download, is one YAML file.
     Vocabulary, per-line parse rules, csv column mapping and the annotated
     examples all live in `backend/ipdb/sources.d/README.md`; the step-by-step
     flow is in the Route A section below and in the manual's chapter 6
     "Add a source with a declaration file (no code)". It compiles into an
     `IpListSource` / `CsvSource` instance — the same registry shape as a
     hand-written source. In-repo copies go to `backend/ipdb/sources.d/`
     through a PR; runtime additions/removals go to the data directory's
     `sources.d/` and the Sources page "Rescan" (or restart); removal there
     is the Sources page "Remove" action, which moves the file into
     `sources.d.removed/` and rescans — direct file deletion is deliberately
     not a supported path (ADR 0030 decision 2).
   - **Route B — Python source.** Only what the declaration vocabulary cannot
     express (the trigger list is the table's second row): custom download
     logic, row filtering, 1→many expansion, nested archives, multi-file
     orchestration, non-trivial per-row classification. Simple key rows —
     one key per line, or a CSV with a key column — are expressible and stay
     on Route A (see the 带证据索引的源 section below). It is one Python file
     in `backend/ipdb/_sources/`. Drop it in, it's
     live — discovery needs no registry list, no decorator, no import. **But
     correct fusion/category behavior still needs in-file metadata
     declaration (category / reliability / authoritative_for, see Phase 3
     step 6); discovery alone leaves a source silently miscategorized.** A
     `.py` file may also be dropped into the data directory's `sources.d/`
     without a PR (security note and `IP_RADAR_DATA_PY_SOURCES` switch in the
     sources.d README; the switch is off whenever `IP_RADAR_PUBLIC_DEMO=1`,
     so demo deployments never load them).

   **Which route (answer in order, first YES decides):**

   | Question | If yes → | If no → |
   |---|---|---|
   | Plain download (one unauthenticated GET) **and** a plain IP/CIDR list, a fixed-column CSV, a one-key-per-line list (`ip_list` + `key_types`), or a CSV with a key column (`csv.keys`) the declaration vocabulary can express? | **Route A** | next row |
   | Anything the vocabulary cannot express — download needs custom logic (multi-endpoint, auth header / API key, gzip/ZIP unwrapping, state machine), reading local files, row filtering, 1→many expansion, per-row classification with a non-trivial mapping, key rows beyond the two declarable shapes (a line recorded as both URL and host domain, algorithm verified per value, complex per-row classification)? | Route B | neither route fits: stop here (per-query APIs are out of scope, see item 3 below) |
   | Should the source join the public source count and the eval bench (owner decides admission)? | in-repo copy of either route, through a PR | data-directory copy, stays private |

   **Where the file lives is a separate decision from the route** (third
   row). An in-repo file — `backend/ipdb/sources.d/*.yaml` or
   `backend/ipdb/_sources/<name>.py` — is public: it joins the public source
   count, the eval bench and the registration tail (Route A step 5 / Phase
   4). A file in the data directory's `sources.d/` (YAML or `.py`) is private
   by default: anonymous queries never see it, it counts toward nothing
   public, and it never loads on the demo deployment.

   Both routes end in the same registry shape (`IpListSource` / `CsvSource`
   instances compiled from the declaration, or hand-written classes), and the
   governance flow — license verification, uniqueness, source-off comparison —
   is identical for both and is never weakened on Route A.
2. **Auto-discovery** (`_registry._discover_sources`) imports every `.py` in
   `_sources/` (skipping `_`-prefixed), finds classes that have both a `name`
   and a `fields` attribute AND are defined in that module, and instantiates each
   with `data_dir=...`. That's the entire registration contract.
3. **Archetypes by criteria, not by memorized list** (decision tree below;
   two upgrade patterns for existing sources: rebuild-override,
   directory-source — see `references/source-archetypes.md` §3b/§3c).
   **Tombstone:** the query-per-IP API base class (`ApiSource`) was
   deliberately removed (PR #13) — a batch-lookup tool cannot afford
   per-IP billing (same rationale as discover-intel-sources' hard gates).
   It does not exist; don't look for it, don't reinvent it.
4. **The lifecycle is `download() → rebuild() → load() → query()`, and the split
   is a hard contract (LMDB storage):**
   - `download(token=None)` fetches and atomically publishes the raw data file.
     It never touches storage.
   - **`rebuild()` is the ONLY write path.** It parses the data file into
     `(cidr, [evidence])` records and calls `rebuild_lmdb()`, which writes a
     brand-new epoch directory, atomically swaps the pointer file, and hands the
     source the new read-only env and the in-memory disjoint fast-path flag
     in ONE required callback, `on_commit(env, disjoint)` (#646): the pair is
     handed over once after the commit, so there is no separate flag callback
     to forget (the pre-#646 three-step hand-over could leave a stale flag
     when the data shape flipped disjoint→nested). If you override
     `rebuild()` and call `rebuild_lmdb(...)` directly, pass
     `on_commit=self._set_reader4` (or `_set_reader6`); `rebuild_dual_family`
     takes `on_commit4=self._set_reader4, on_commit6=self._set_reader6`.
     Rebuild runs through the UpdateManager queue — never
     call it from `load()` or `__init__`.
   - **`load()` is pure mmap.** It opens whatever env the pointer names (returns
     0 if none exists), reads the sidecar count/cov files, and never parses or
     rebuilds. Cold start with no env → count 0 until the scheduler rebuilds.
   - `query(ip)` reads through the env; if it hits an env just closed by a
     concurrent rebuild, it re-reads the pointer, reopens, and retries once.
   - `health()` derives staleness from the DATA file's mtime (convention 4).
5. **Route every field deliberately** (the three-way rule + Evidence tiers,
   Phase 1) and keep the seven non-negotiable conventions.

## Phase 1 — Research the feed (do this before writing code; BOTH routes)

Route A skips the implementation phases below, **not** this one: roster diff,
freshness gate, license gate and the CDN edge-share check are admission
requirements for every source, declared or hand-written. The Phase 1 output
fields that name class attributes (`parse_raw` / `parse_row` / `harvest`,
`stale_days`, `reliability`, `key_types`) instead map to declaration fields
(`parser` + `ip_list` / `csv` + `key_types` / `csv.keys`, `stale_days`,
`reliability`): simple keyed rows — one key per line, or a CSV with a key
column — go Route A (vocabulary in `backend/ipdb/sources.d/README.md`,
section "带域名 / URL / 文件哈希行的声明"); key rows beyond those two shapes
are still a
Route B trigger. **Phase 1 ends with the route decision (the mental-model table): Route A leaves this phase straight for the Route A section and stops there; only Route B continues to Phase 2–4.**

**准入判据以 `doc/SOURCE-ADMISSION.md` 为准(#1485,2026-12-21 所有者采纳):**硬门、许可四类口径、新鲜度门与清单静置硬线、条目取舍表、起始可靠度、贡献与成本门槛、观察期与转正的定稿规则都在那份文档;本技能写流程,文档写判据,冲突以文档为准(改文档走所有者裁决)。

**Roster diff (mandatory, first):** run `cd backend && python -m ipdb._registry --roster` and diff the candidate's feed domain against every row's `download_host` (and its sublists column if present). A match means the publisher is already integrated — STOP framing this as a new source; unconsumed same-publisher signals go through the **existing** source's `SIGNALS`/`_LISTS`/map (dataplane precedent, 2026-09-05). Record "no match" in the Phase 1 output before proceeding.

Answer these about the candidate feed. The answers determine the archetype and
half the source's attributes. Grab a real sample (download a few lines / hit the
API once) rather than guessing from docs.

| Question | Why it matters | Where the answer goes |
|---|---|---|
| Static bulk file, or query-per-IP API? | Decides archetype (download+rebuild vs on-demand) | archetype choice |
| Format: plain IP list / CSV / TSV / JSON / ZIP-wrapped / gzip / .mmdb? | Decides base class + parse hook | `parse_raw` / `parse_row` / `harvest` |
| Auth: none, API key, or licensed? | Sources read their **own** env var in `__init__` | `__init__` + `.env` |
| Update cadence (hourly / daily / weekly)? | Sets staleness threshold | `stale_days` |
| What fields does a row carry? | Drives `fields`, classification map, routing | class attrs + in-module `_MAP` declaration |
| Key types: which of domain / url / hash does a row carry? | Keyed rows go to the evidence index (`has_keys` / `key_types` / `harvest_keys`, see the 带证据索引的源 section) | Route A: `key_types` + `csv.keys` (or a keyed `ip_list`). Route B: `key_types` class attr — subset of domain/url/hash in fixed order; IP-only candidates have no such declaration |
| How trustworthy / authoritative is this feed? | Weight in fusion | `reliability` (a new source starts at 0.60; 0.5 only for the no-vote cases listed in `doc/SOURCE-ADMISSION.md` §1.4) |
| License / attribution / rate limit / quota? | Compliance + quota handling (license gate below — mandatory) | `data_license` / `attribution` class attrs + module header evidence note |

Capture the **raw sample** verbatim (3–5 lines). You need the exact column
order / delimiter / comment style to write the parser.

**Freshness gate (mandatory, mirrors discover-intel-sources):** before proceeding, verify the feed is alive. If the sample embeds a `Last updated` / `Generated` / `As-of` timestamp, confirm it is <30 days old. If it has no internal timestamp, verify publisher liveness — a GitHub commit / official changelog / release within 30 days, OR observed content change across ≥2 fetches on different days. `file-mtime` and "the URL responded" are NOT liveness evidence (a sunset feed re-serves a frozen file and bumps the mtime). Also open the **publisher's homepage** (not just the feed URL) and look for shutdown / sunset / deprecation banners or announcements — a dying site can keep serving fresh-looking files while the front page already says goodbye. sblam (removed 2026-11-22, #402) carried a Polish shutdown banner on its homepage for two months before the whole site went 410; the intake had checked license and exclusivity but never opened the homepage.

If the feed fails this gate, STOP — do not implement; tell the user the feed appears sunset and point them to `discover-intel-sources`'s hard-gate for the rationale. (Verification / dry-run sources — fictional feeds used to validate the pipeline — may bypass the gate with the exemption recorded in the Phase 1 output.)

**License gate (data_license, mandatory; #1651):** before implementing, read the upstream's license / terms-of-use ORIGINAL TEXT (the terms page itself, or the repo LICENSE file — not a third-party summary) and record the evidence in a comment next to the `data_license` class attribute: verbatim quote + terms URL + verification date + who verified. The `data_license` value may only come from the closed set in `scripts/check_data_license.py` (`ALLOWED_LICENSES`): a standard SPDX id when upstream grants one, or a `LicenseRef-<publisher>-<term>` short name for non-standard terms; a new value first joins that table via review, no bypass. If the original text cannot be found: **STOP — do not implement; undeclared license = default REJECT** (#1485, adopted by the owner on 2026-12-21; the rule is `doc/SOURCE-ADMISSION.md` §1.2; precedents: shreshta_nrd, dontcrash_nrd REJECT — `docs/research/2026-12-19-discover-non-ip-keyed/rulings.md` §十 Q14). A new source takes `unknown` ONLY under the owner exception: the owner explicitly rules to admit, and then all four records are mandatory: ① declaration value states the status (`LicenseRef-<publisher>-Attribution-Pending` or `unknown` — value is a status marker only, no confirmation is in flight), ② PR body marks "license pending / not obtained, owner ruled to admit", ③ reliability floor 0.5 + verdict suspicious (sgitf_ai_agents precedent, same rulings file §十一; certsi_hashes same-stance ruling §十二), ④ a follow-up evidence ticket, its number recorded in the PR body. **Scope (owner rulings 2026-12-22 and 2026-12-23; `doc/SOURCE-ADMISSION.md` §1.2):** verify the license the direct upstream itself declares for this list. A second upstream's terms are recorded in the source note only. When the list is hosted on a platform (GitHub, GitLab, a vendor's platform) and the platform's own terms say nothing specific about the list, do not chase the platform's terms. GPL-licensed feeds are admitted; whether and how they enter the public export is decided later, when the export repository picks its license.

**CDN 边缘网段占比体检(知情项,不是门槛;#1491,2026-12-20):**在 Phase 1 拿到真实样本后,顺手跑一下 `python3 scripts/cdn_edge_share.py <样本文件> --edges <主检出>/backend/data/cdn_edges.csv`——工作树里网段文件不在缺省路径,必须加 `--edges`(#1534 评审 P1-2);样本用整份文件或至少几百行,三五行的样本量占比没有意义(#1534 评审 P2-2)。量一下样本里有多大比例的 IPv4 地址落在 CDN 边缘网段(Cloudflare / CloudFront / Fastly 三家,网段来自 cdn_edges 源)。占比高说明这个源在把 CDN 共享出口当攻击 IP 记——不是这个源错,CDN 出口确实可能承载恶意流量(#1433 所有者裁决:「cdn 是可能被恶意使用来走攻击流量的,这个没问题」,出处 docs/reports/2026-12-19-1433-second-edge-intel/rulings-2026-12-19.md);但要看的人知道这件事。所以:**占比超过 1% 不挡收录**,只要在工单里写明占比、来源与量测日期即可。判例:webattack 样本 182 / 2,865 = 6.4%,照样收录(#1433;#1483 合并待整合链)。网段文件缺失或候选文件不在/解析不出地址时它打「没量到」并非零退出——照实写,不猜数。

### 数据里有域名 / URL / 文件哈希的行(带证据索引的源)

普通的 IP 源到这里为止。**先看能不能走 Route A**:一行一个键(`parser: ip_list`
+ `key_types`)和 CSV 一列是键(`csv.keys`)两种形状今天声明得出来,写法见
`backend/ipdb/sources.d/README.md` 的「带域名 / URL / 文件哈希行的声明」一节,
Route A 的第 2、5 步各有键的注意事项(第 1 步的草稿命令不认键列)。其余的(一行同时记 URL 和主机域名、
按值长度核对算法、每行分类复杂)才走下面的 Python 路线。如果源的数据里还有
域名 / URL / 文件哈希的行,下面六件事是多做的,
逐项清单在 `references/keyed-source-checklist.md`,接之前照着勾。

1. **研究阶段先把「类型」那一列的取值数出来。**拿真实样本,对声明类型的列去重计数,每个取值写上
   行数,再给每一类写去向:进 IP 库、进证据索引、丢弃(带理由)。只写实测到的取值——ThreatFox
   那次照文档写了字面 `hash`,实测只有 `sha256_hash` / `md5_hash` / `sha1_hash`。
2. **类体声明 `has_keys = True`,并声明 `key_types`。**`has_keys` 不声明,这些行只在
   `harvest()` 里被跳过,不报错、不留痕。带证据索引的源还必须声明 `key_types` 类属性:取值是
   domain / url / hash 的**子集**,顺序固定 domain → url → hash(与
   `KEY_TYPES`,`backend/ipdb/_source_state.py` 同一张闭集)。声明在类创建处 fail-loud:
   `has_keys=True` 而缺 `key_types`、声明了 `key_types` 却没声明 `has_keys`、取值越界、乱序,
   都直接 TypeError(守卫测试
   `backend/tests/core/test_keyed_only_sources.py` 的
   `test_has_keys_requires_key_types_declaration` /
   `test_ip_rows_false_requires_has_keys`——后者守的是「`ip_rows=False` 的源必须
   `has_keys=True`」);
   收割时超出声明的类型会在 `_strkeys` 的行收集处记 WARNING(证据不丢),各源测试钉住
   「收割类型 ⊆ 声明」。声明值同时是前端源管理子页签的成员依据(#1371)。
3. **「一行 → 证据」只写一段。**IP 行和域名 / URL / 文件哈希的行调同一个私有函数,不许抄第二份。范本按数据形状挑一个通读:`threatfox.py`(`_fields` 一行 → 字段 dict,再 `_evidence` dict → Evidence;CSV,下载要密钥)、`tweetfeed.py` / `urlhaus.py`(CSV,`_evidence(row, unknown)` 同款)、`ransomware_live.py`(STIX 包,`_evidence(ind, parsed, …)`,`harvest_keys` 另写;下载要密钥)、`netapi_domains.py`(JSONL,只有域名行、`ip_rows = False`,`_row_evidence(row, ctype, threat_type)`);简单基类也能带证据索引,现成先例 `threatcluster.py`(`CsvSource` 子类,覆写 `harvest_keys`)。现役名单现场读,不背数:`rg -l "has_keys = True" backend/ipdb/_sources/`。
4. **写 `harvest_keys()`**,产 `(标准写法, 证据)`:按声明的类型选 `normalize_domain` /
   `normalize_url` / `normalize_hash`(`_keys.py`),不按值的长相猜;归一函数回 `None` 的行跳过并
   计数;文件哈希声明算法和值长度对不上就丢;短行计数后跳过,不抛——收集证据索引先于 IP 重建,
   这里一抛整轮 IP 刷新跟着失败。跑完发一条汇总日志(行数 / 接受 / 拒绝 / 前三名原因)。
5. **测试两边都钉。**夹具十行以内,调 `rebuild_with_keys`(不是 `rebuild()`),IP 库和证据索引的
   `.count` 各对上,`query_key` 逐字段对上,该丢的行确实丢了。测试里凡把 `rebuild` 换成假函数的,
   必须同时把 `harvest_keys` 也换成空迭代,否则会往数据目录写真的证据索引。
6. **验证阶段核对两项。**`scripts/materialize_source.sh` 已自动走 `rebuild_with_keys` 建证据索引,
   并断言 `<数据文件名>.strkeys.lmdb.ptr` 存在、打印 `ptr(keys)` 纪元与 `count(keys)` 行数;哨兵
   `--sentinel` 对同时产出 IP 行与域名 / URL / 文件哈希行的源,已同时抽 20 个 IP 与 20 个查询
   对象回查。只带域名 / URL / 文件哈希、不带 IP 行的源,接入关今天评不了,PR 里写明并请所有者裁;声明源的键级重合读数由物化脚本 `1b/3` 步自动跑(`--keyed-overlap`,只报数)。地理类源(`category = "geo_asn"`,不指控任何地址)免接入关和语义矩阵闸,PR 正文书面写一行;建库、哨兵、覆盖率、独占率照旧(`doc/SOURCE-ADMISSION.md` §1.9)。

合入之后,除了测试与门,还有**五处要手工登记**——清单在 Phase 4 的「带证据索引的源:合入后五处」☐ 块,文件与函数都写在那一张表里(哪些会自动纳入也写在同一处)。漏一处,评估读数或文档门就静默缺一块。

### Per-field routing — the three-way rule + Evidence tiers

For feeds carrying threat categories, the governing rule (established 2026-08-15):

1. **`classification_type` ← the mapped IntelMQ-class value** — the fusion axis.
   Produce it with `normalize(raw, YOUR_MAP)`; never pass a raw value through.
2. **`native_categories` ← the raw threat-type/category values**, verbatim
   (frontend renders them as chips; unmappable values survive here).
3. **`tags` ← noise-filtered raw tags** — drop structural noise (architecture
   tokens like `32-bit,elf`) and values already captured in `malware_name`.

Asset slots additionally keep per-slot native labels in the **`native_types`
dict** (e.g. `native_types={"is_vpn": "VPN"}`), serialized as the internal
`_native_types` key.

**`extra.native_type` is a dead convention — never emit it.**

Everything else routes by tier. **Ground truth is the live frozensets in
`_evidence.py`** — read them, don't recall them:
`grep "SLOTS\|CORE_FIELDS\|ALL_KNOWN" backend/ipdb/_evidence.py`.
Tier semantics (stable) vs membership (code-decided):

| Tier | Lands in | Semantics |
|---|---|---|
| Core (drives fusion) | `Evidence.<core_field>` | classification/verdict/reliability/confidence decay axis |
| Canonical scalar slots | `Evidence.<slot>` | one-value-per-IP fields, strategy-merged |
| Canonical rich slots | `Evidence.<slot>` | list/numeric evidence detail |
| Canonical asset slots | `Evidence.<slot>` | boolean/string asset statements, no scoring |
| Long-tail / feed-specific | `Evidence.extra[<key>]` | everything else, lossless |

The query path (`route_record()` in `_evidence.py`) auto-folds any key outside
`ALL_KNOWN` into `extra`, so a wrong routing guess is recoverable — but a field
you forgot to emit is lost. When in doubt, put it in `extra`. **Slot
governance:** add a canonical slot only when a 2nd source needs it (`city` is
the one sanctioned exception, added 2026-08-15 ahead of the GeoLite.mmdb city
source, which will make city a two-source voting axis).

**Output of Phase 1:** a one-paragraph decision: the route (A = declaration file, B = Python source, with the trigger that forced B) + the destination (in-repo through a PR for a public source, or the data directory for a private one) + archetype + the class attributes (on Route A: the declaration fields) + the env var name + whether a new classification map is needed + the per-field routing table + the CDN edge-network share (or "not measured" and why). Confirm with the user before implementing if anything is ambiguous.

+ freshness verified (<30d internal ts OR publisher-liveness evidence recorded)
+ data_license evidence recorded (verbatim quote + terms URL + date + verifier); `unknown` only with the owner exception + follow-up ticket

## Route A — Add via a declaration file (no code)

The five steps below follow the manual's chapter 6 "Add a source with a
declaration file (no code)" and `backend/ipdb/sources.d/README.md`: those two are the
source of truth for field meanings, per-line rules, csv options and the
annotated examples — this section is the routing wrapper around them, and if
the two ever disagree, the manual / README win (fix this file). The compiled
instance is an `IpListSource` / `CsvSource`, so the Evidence contract,
conventions and fusion behavior of this skill apply unchanged.

1. **Write the YAML and put it where it belongs** (manual step ①). Save a
   real sample file first (a few hundred lines minimum — a 3-line sample
   can't prove a column mapping). csv feeds: `cd backend && python -m
   ipdb._declarations --draft <sample-file> [--rows N]` reads the sample and
   prints an annotated draft — it fills `delimiter`, `header`, `ip_column`
   and `sample.input` / `sample.expect`; every governance field stays a
   `# TODO(人填)` comment, so a draft saved as-is fails validation by design,
   and it cannot infer column meanings or classification values; it does not
   recognize key columns either — `key_types` and `csv.keys` are hand-written,
   and key-row `expect` entries are hand-written (`--expect-for` exits 1 on
   keyed drafts). A pure
   IP/CIDR list gets no draft at all: copy the annotated `ip_list` example
   from the README or manual §6 and hand-write `sample.expect`. Then fill
   the governance fields with the Phase 1 answers — `data_license` (closed
   set, evidence quote next to it in your PR or ticket), `attribution`,
   `provenance_tier`, `reliability` (a new source starts at 0.60, or 0.5 for the
   no-vote cases in `doc/SOURCE-ADMISSION.md` §1.4 — owner ruling 2026-12-23;
   the value must equal a tier an existing source
   already uses), `category`, `classification_type`, `verdict`, `publisher`
   (a publisher distinct from the source name needs two sources using it;
   with one, `publisher` = `name` and the organization goes in
   `attribution.name`), and the csv column mapping (`csv.columns`; unknown
   fields and unknown csv options are rejected). Two destinations, two
   identities:
   - **private (the default):** the data directory's `sources.d/` — in the
     container `/app/data/sources.d/` (create it yourself; container uid
     10001 must be able to write it, or the Sources page "Remove" action
     cannot move the file later), on a non-docker dev machine
     `backend/data/sources.d/`. Docker-only machines: `docker compose exec
     ipradar mkdir -p /app/data/sources.d`, then `docker compose cp
     <your-source.yaml> ipradar:/app/data/sources.d/<your-source.yaml>`.
   - **public:** the same file in `backend/ipdb/sources.d/`, through a PR —
     it owes the registration tail in step 5 before merge.
2. **Validate** (manual step ②): `cd backend && python -m ipdb._declarations
   --validate` — read-only, scans both directories, compiles each
   declaration and cross-checks its `sample` against the parser output; one
   `OK` or `ERR <path>:<line>: <reason>` line per file, exit code 1 on any
   `ERR`. In docker: `docker compose exec ipradar python -m
   ipdb._declarations --validate`. Known boundary: an in-repo file with an
   error is reported first and the data directory is scanned only after it
   is fixed. The single-publisher rule is enforced per location: a
   data-directory declaration gets a per-file `ERR` here and is skipped at
   rescan — the service still starts; an in-repo declaration is not
   pre-checked for it by `--validate` and explodes at startup, where CI's
   import leg goes red (#1842). After editing the csv mapping, `verdict` or
   `classification_type`, regenerate the expectation: `python -m
   ipdb._declarations --expect-for <draft-file>` recomputes `sample.expect`
   and prints only the `sample:` section (human comments kept); paste it
   back, then re-run `--validate`. Keyed declarations (`key_types` or
   `csv.keys`) are an exception: `--expect-for` does not recompute key rows
   today — it exits 1 and you hand-write the key-row entries (shapes in the
   README section "带域名 / URL / 文件哈希行的声明").
3. **Activate** (manual step ③): Sources page "Rescan" (or
   `POST /api/sources/rescan`; file watching does not exist) — the file shows
   "Added" in the result panel. Each file's outcome is its own: a file with
   an error is listed as `error` and, if an earlier good version of it was
   loaded, that version keeps running; for data-directory YAML both the
   `republishes` reference and the single-publisher `publisher` rule are
   per-file errors (#1842, #1846). Only a cross-file constraint that survives
   to the derived-table refill — today data-directory `.py` sources — voids
   the whole batch (`applied: false` with a reason): registry, derived tables
   and pools stay untouched. Rescan only scans the data directory: an in-repo
   copy loads at the next startup / deploy after its PR merges, Rescan does
   not see it. Removing a data-directory source is the Sources page "Remove"
   action (it moves the file into `sources.d.removed/` then rescans) — never
   delete the file by hand (ADR 0030 decision 2).
4. **Key opt-in** (manual step ④; private sources): data-directory sources
   are private — anonymous queries never see them. In Admin → API Keys, turn
   OFF that key's "All sources" switch, then tick the source (the ticked list
   is frozen once you turn the switch; newly added sources must be ticked
   again).
5. **Let it build, then evaluate** (manual step ⑤): the declared source
   downloads and rebuilds through the ordinary scheduler like any other
   source, then goes through evaluate → tune. A keyed declaration (with
   `key_types`) owes an explicit action after its first build: run
   `bash scripts/materialize_source.sh <name>` with
   `IP_RADAR_DATA_DIR` pointing at the mirror data directory — this is
   what triggers the key-overlap probe; nothing runs it automatically for
   scheduler-built sources. The script's `1b/3` step runs
   `python -m ipdb._eval --keyed-overlap` (report-only, human decides);
   attach the readings to the PR. (Data-directory declarations are
   rejected at the script's sentinel step per #1835; the probe readings
   still come out of the `1b` step before that.) A declaration without IP rows
   cannot be judged by the IP admission gate — the key-overlap readings
   are what the owner reviews. **A public (in-repo) declaration
   owes the full registration tail** (ADR 0030 "cost" item 1) before merge —
   these registration surfaces only see in-repo sources
   (`scripts/check_source_counts.py` and `scripts/check_data_license.py` scan
   the repo; the roster test reads the registry). The tail splits in two:
   one command writes what a machine can derive, and the rest is yours.

   *Machine-written, one command:* `python3 scripts/check_source_counts.py --fix` writes the README / GLOSSARY / social-preview SVG source counts, the declaration's manual appendix row (both manuals), the metadata snapshot rows (OLD_CATEGORIES / OLD_RELIABILITY in `backend/tests/core/test_metadata_derivation.py`), the discovery smoke count and the `infra_noise_filter` declarer row, the derived counts in the `frontend/src/components/__tests__/DbStatusBar.test.tsx` fixture, and the docs-repo `docs/CODEMAP.md` header count (that one only when the docs repo is present), then re-checks and prints the hand list — every line left there is yours to do. `--fix` also re-renders the two README pipeline SVGs at the end via `node scripts/render_readme_diagrams.mjs` (it reads the same script's `--json`); when node is missing it prints a hand line and you run that generator yourself.

   *Hand-done, each one:* a line in `ops/pipeline-core/feeds.txt` (or the test's
   exemption table), the eval frozen artifacts (keyless sources), the CHANGELOG
   entry, `docs/CODEMAP.md` source counts (the gate reads that file only in the
   main checkout), the social preview PNG re-export and the GitHub upload (see
   Phase 4), and the PR body's four-knob owner sign-off section. Three kinds of pin
   line stay hand-edited on purpose: a snapshot value that changed, a row
   left behind by a retired source, and the ticket note on a declarer row
   `--fix` has just inserted — the gate reports the first two and prints
   the hand list; `--fix` leaves all three alone. The materialization sentinel and the eval gates of Phase 4 apply
   to it the same way. **Data-directory
   declarations count toward none of this:** they are private sources, they
   do not enter the public source count, and none of those registration
   surfaces change.

**Governance parity (NOT weakened):** the freshness gate, the license gate
(original-text verification, closed-set value, `unknown` only via owner
exception), the roster diff, uniqueness (`name` and `filename` unique
repo-wide, checked by `--validate`) and the source-off comparison / admission
gates for public sources are the same requirements as Route B — a
declaration file is a packaging difference, not a compliance discount. Route
A has no source module, so there is no per-source pytest; the built-in
`sample` cross-check inside `--validate` is the parse-shape gate. What the
declaration route does not support today (manual §6 "not yet supported"):
API-key / authenticated downloads, reading local files, the "entry count
halved → refuse" guard and folder watching — each one is a Route B trigger,
not a reason to hand-wave Route A.

## Phase 2 — Pick the archetype (Route B)

Route A is complete after its five steps; everything from here through Phase 4 is the Python route. **You are in Phase 2 only because Phase 1 answered "Route B"** — the feed needs something the declaration vocabulary cannot express (the trigger list is the mental-model table's second row). If it turns out to be a plain IP/CIDR list or a fixed-column CSV after all, stop and go back to Route A: a hand-written `IpListSource` / `CsvSource` for a feed a declaration can express only duplicates what the compiler already builds.

```
Is it a static file you download once and load into LMDB?
├─ YES
│  ├─ Plain IP/CIDR list, or fixed-shape CSV/TSV with no row-level logic?
│  │     → NOT HERE — that is Route A (a declaration file compiles into the
│  │       IpListSource / CsvSource; spamhaus, tor_exits, tweetfeed,
│  │       f3csystems are the existing hand-written equivalents —
│  │       read them, don't copy them for a new source)
│  └─ Gray zone: any of — filter rows / conditional field routing / 1→many
│      (range→CIDR) / nested archive (ZIP/gzip) / multi-file / REST state
│      machine / per-row classification with non-trivial mapping (priority
│      fallback, tag filtering — plain per-row columns fit CsvSource §2) /
│      .mmdb binary input?
│        → Source subclass         (threatfox, ip2proxy, otx, sapics_origin_asn…)
│          implement download() (or at least override validate_content,
│          #1164) + harvest() -> (cidr_str, Evidence) pairs;
│          (validate_content takes a re-iterable line sequence since
│          #1865 A3: `validate_content(self, lines)` — lines is a
│          FileLines (chunked read, incremental decode, splitlines
│          boundaries); never read the whole file in an override)
│          inherit rebuild() (LMDB write: per-CIDR accumulate + full-evidence
│          dedup, or single_evidence streaming) / load() (pure mmap) /
│          query() (env with reopen-retry) / health() / _http_get().
│          (.mmdb input note: read it with maxminddb>=2.0 — re-added as a
│           read-only dep; mmap-iterate in harvest(). First case: geolite_city.py.)
└─ NO bulk file at all (query-per-IP API only)?
      → STOP. Per-query API sources are out of scope for this tool
        (cost model — see the tombstone in "5-minute mental model" #3;
        discover-intel-sources' hard-gate table has the full rationale).
```

**Upgrading an existing source** (archetypes §3b/§3c): an `IpListSource` gaining
per-row fields without switching bases → **rebuild override**; a publisher with
many sub-lists → **directory source**.

**Templates are real files, not skeletons** — pick by the criteria in
`references/source-archetypes.md` §1–§3c, then read the cited exemplar
end-to-end (each section names its 1–2 anchor files) and copy from it. For a
new source the starting point is `sapics_origin_asn.py` (Source subclass — the
canonical harvest template; #1845 retired iptoasn, the former exemplar). For a zero-overwrite IpListSource the exemplar is now the
declaration itself: `backend/ipdb/sources.d/binarydefense.yaml` (what a
plain per-line IP list compiles into). IP lists with parse options and
csv sources with thresholds also go by declaration now: the exemplars are
`backend/ipdb/sources.d/hookzof.yaml` (`split_on` + `evidence`) and
`backend/ipdb/sources.d/ipsum.yaml` (`csv` + `min` gate). To see what an
override looks like, consult the 存量源留代码名册 in
`backend/ipdb/sources.d/README.md` (e.g. the `tor_exits` source, which
strips a per-line timestamp that a declaration cannot express, so it stays
hand-written; the former exemplar `myip_ms.py` was retired #1802,
2026-12-28); a new source of
that shape goes Route A (upgrading one of
those existing sources is a different job — §3b / §3c below).

## Phase 3 — Implement (Route B only; TDD: test first, code second)

**执行路由(2026-10-10 用户定;2026-10-20 起载体改 MP 包,原 superpowers 技能已停用)**:本 Phase 与 Phase 4 的代码改动,在具备 subagent 工具的会话里走 subagent-driven-development——每票一个全新上下文的实现者子代理 + 任务评审 + 整分支终审,实现侧技能用 MP 包(mattpocock/skills)的 implement/tdd;无 subagent 工具的会话内联执行,但保留本 Phase 的 TDD 硬序、ledger/ruling 与 Phase 4 的基线对照纪律。

**Hard order — write the source's test BEFORE the source file (RED → GREEN).**
Phase 4's per-source test is not an afterthought: write it first in
`backend/tests/sources/` (same `<name>` stem as the source file; sample
file → `rebuild()` → `query()` assertions for the classification/routing
you declared in Phase 1), run it, watch it fail for the right reason
(module/class not found), THEN create the source file and make it pass. Tests-after encodes "what does this
do?"; tests-first encodes "what SHOULD this do?" — this repo's contract is
the latter.

Before writing any code, also take a full-suite baseline (Phase 4 explains
the drift-aware diff you'll need it for).

1. **Create `backend/ipdb/_sources/<name>.py`** (filename stem matches the
   `name` attribute — house style; every existing source does). That path is the public, in-repo location. A private Python source goes into the data directory's `sources.d/` instead: it is private by default, needs `IP_RADAR_DATA_PY_SOURCES` left on (the default), and never loads when `IP_RADAR_PUBLIC_DEMO=1` — read the `.py` security note in `backend/ipdb/sources.d/README.md` before dropping code into a data directory.
2. **Define the required class attributes** (see the archetype skeleton). At
   minimum: `name`, `fields`. Downloadable sources also need `url`, `filename`,
   `stale_days`, `reliability`, `authoritative_for`. Every source also declares
   `infra_noise_filter` explicitly (see step 6). Threat sources need
   `classification_type` + `verdict` (or per-row classification in
   `parse_row`/`harvest`). With `classification_type` set,
   `get_insert_data()` returns `Evidence(...).to_dict()` — one
   classification/verdict/reliability dict per CIDR.
3. **Read your own env vars in `__init__`** — the registry passes ONLY
   `data_dir`. Never expect the registry to hand you a key. **If the key must go
   in an HTTP header** (most APIs), override `download()` to send it; the
   `Source` base exposes `_http_get(url, headers=...)` (retries + `User-Agent`
   + auth headers). See `references/source-archetypes.md` §3. Always import
   the UA: `from ._base import DEFAULT_USER_AGENT` — pass it when calling
   `download_file` directly too; never paste the literal (guard:
   `backend/tests/source_infra/test_user_agent_one_source.py`).
4. **Implement the parse hook** for your archetype (`parse_raw` / `parse_row` /
   `harvest` / `query_api`). Preserve raw native values per the three-way rule
   and normalize the classification — see `references/classification.md`.
5. **If the feed has its own category vocabulary**, declare the `{native: intelmq}`
   map **in your own source module**, next to your parsing code (declaration
   surface, #409). Model it on `THREATFOX_MAP` (`_sources/threatfox.py`) /
   `BLOCKLIST_DE_MAP` (`_sources/blocklist_de.py`) / `PROXY_MAP`
   (`_sources/ip2proxy.py`) / `URLHAUS_THREAT_MAP` (`_sources/urlhaus.py`).
   `_classification.py` keeps only the shared vocabulary + normalize lanes; a
   test trips if any module-level dict reappears there.
6. **Declare metadata in the source file itself** — the central dicts
   (`SOURCE_CATEGORIES` / `SOURCE_RELIABILITY` / `AUTHORITATIVE_SOURCES`) are now
   **derived** from source class attrs at registry load; hand edits are
   overwritten on next startup. In your source file declare:
   - `category = "threat" | "geo_asn" | "asset"` — required for EVERY source; omit (or leave the `"other"` default) and the UI groups it under `other`. **Startup fails loudly** if the value is not one of the four enum values.
   - `reliability = <0–1>` — feeds two consumers: (1) the scalar merge path (`_to_attributions`) and (2) STIX export's source-identity `x_reliability`. Default `0.5` on both if omitted. **Never rely on that default for a new source (owner ruling 2026-12-23):** every new source starts at 0.60 — one starting value for all, no exception up to the 0.85–0.90 tier; 0.5 only for the no-vote cases listed in `doc/SOURCE-ADMISSION.md` §1.4. A source that omits the attribute silently lands at 0.5, i.e. listed but casting no vote.
     Declared reliability has **no data support for ranking sources** (#544;
     readout 2026-11-27 in the docs repo,
     `docs/reports/2026-11-26-arch-r4-landing/_prep/读数-论文八问-第2-3-6问.md`,
     owner ruling 2026-11-28): across the 37 usable sources of the
     2026-11-25 round — the count under the then mover floor of 10 — the
     measured agreement rate theta sat at least 0.1 below the declared
     value for every source, and the rank correlation between declared r
     and theta hovered at ≈0 across all three rounds (Spearman 0.099 /
     0.054 / −0.060). Theta itself is the share of a source's assertions
     where at least one lineage-independent source also lists the same
     address, shrunk toward the market rate of that classification type —
     it is **not** accuracy. Declare the value honestly; it weights fusion
     and STIX source identity, it does not order sources by measured
     precision. The same evidence discipline covers prose: any percentage or
     row-count figure in the source docstring or comments carries its measured
     source and date — an unsupported number is a claim without evidence
     (philosophy 6; PR #1060 shipped 'about 0.3%' with no source).
   - `authoritative_for = ("is_proxy", ...)` — tuple of fields this source truly produces and is the display-layer authority for (e.g. `is_proxy`/`is_tor`/`is_vpn`/`service`; any routing slot is accepted); registry inverts it into `AUTHORITATIVE_SOURCES` (attributions / STIX `x_authoritative` / api/sources — display only, **no fusion effect**). Empty by default. Non-routing-slot axes like `is_malicious` fail `_AUTHORITY_FIELDS` validation at startup (SM-F1 phantom prune).
   - `republishes = ("spamhaus", ...)` — if this feed substantially overlaps another registered source **as a republisher** (measured same-address co-occurrence — not proof of verbatim copying: a shared upstream or two feeds independently banning the same addresses look identical; the dedup check only fires on co-occurring addresses, so the distinction doesn't change the direction), declare the original(s) here **on the republisher**, with the measured co-occurrence rate + date + denominator口径 in a comment next to the declaration. What a declaration does (#464): when both sources hit the same address and the original's coefficient is not weaker, the republisher is dropped as an echo (no vote); and the eval side no longer counts the pair as corroboration; and the badge's first-hand source count shares the corroboration flag's pipeline (#576: per accusing classification group `accuser_pool` → `dedup_lineage`, then only sources with coefficient > 0 and not `derived` count — chain dedup follows `dedup_lineage`'s current keep-the-stronger rule). Scoring and eval read the **same one attribute** (`_registry._apply_lineage_anchors` fills `LINEAGE_ANCHORS` at startup, and the eval republish closure derives from the same declarations) — never re-declare lineage in a central table. Enforcement lives in `_registry._apply_lineage_anchors` (NOT `_validate.py`): anchors must be registered source names — a typo, a retired source, or an anchor source that failed to instantiate during discovery (discovery only warns+skips) fails startup loudly; a bare string like `republishes = "spamhaus"` is rejected too (must be a tuple — `tuple()` would split it into single characters). Aggregators that re-aggregate many upstreams declare `derived = True` instead; a source may carry both (`firehol` does). Empty tuple = **no declaration** (neutral, not "original content"). Threshold: there is no fixed line — the four declared pairs measured ≥98% co-occurrence, while an undeclared pair (`sw_scanners` × `dshield`) measured 83%; if unsure, don't declare. Note for non-threat sources: scalar voting (`_merge.py` `LogOddsVoting.merge`) shares the same dedup function, so declaring `republishes` on a geo/asset source affects scalar-field merging too.
   - `infra_noise_filter = True / False` — **声明契约(#531 裁决 2026-11-28):每个源必须在自己类体里显式写这个开关,不许继承缺省**(契约测试 `backend/tests/source_infra/test_infra_noise_filter_contract.py` 会红)。基类缺省已是 `True` = 新接入的源默认打开载入期基础设施地址过滤(`_curated_infra.CURATED_CSV` 单址集在 rebuild 载入面被挡,原始文件不改;名单里的地址被单一源指控是反复出现的误报形状:114DNS/ControlD/1.0.0.1)。想开写 `infra_noise_filter = True`;要关才写 `infra_noise_filter = False` 并在行旁注明理由(只产网段的地理类源、以及名单本身这类源——`infra_services` / `root_servers` / `dns_public`——写 `False`;其余新源,含单地址的代理 / VPN 名单,写 `True`)。**抄存量范例时注意它们带的是 `False`**(存量源为保持行为不变都显式关着,类体 60 个 + 声明 YAML 11 个,如 `sources.d/binarydefense.yaml`),新威胁源别把这一行照抄。自己覆写 `rebuild()` 的源必须调 `super().rebuild()` 或自己构造 `InfraNoiseGate`,否则这个开关不生效。把覆写 rebuild 的源的开关翻成 True 之后,存量数据不会自动带上过滤——族级增量判断「数据文件没比族指针新就跳过重建」(`backend/ipdb/_sources/_lmdb.py`)会把开关关着时建的族跳过,要手动更新该源或递增 `HARVEST_REV` 让它重建(判例 #450/#514/#439)。测试路径写仓根相对路径(带 `backend/`),否则 `test_skill_code_references_resolve` 报找不到文件。名单增改由所有者裁决。
   - `data_license` / `attribution` —— **数据许可声明(#1510 切片 1,#1622 全量,#1651 流程)**:每个源类必须显式声明这两个属性(闸:`scripts/check_data_license.py` 闭集 + `backend/tests/sources/test_data_license.py` 运行时腿,新源漏登必红)。`data_license` 取值只从闭集里选(标准 SPDX id 或 `LicenseRef-<出版方>-<条款短名>`;新值先带证据走评审进表);**许可不明不再是拒收理由**(2026-12-28 所有者裁,取代 #1485 的「缺省不收」,`doc/SOURCE-ADMISSION.md` §1.2);许可只看直接上游,托管平台对清单本身没有单独条款的不追,GPL 照收、导出面的约束等导出仓选许可证时定(2026-12-23 所有者裁);许可不明的源照常过其余各关、由所有者逐源裁;加进来时写 `unknown` 并开补证票,须留四件记录,见 Phase 1 license gate。`attribution` 至少 `name` + `url`,条款给逐字署名串时加 `text`(CC BY 源必须带逐字串,判例 #1483)。取证证据(条款逐字引文 + 链接 + 核对日期 + 核对人)写在 `data_license` 赋值行旁的注释里,格式对齐第一批(urlhaus / dataplane 等)。
   - `rebuild_write_mode` —— 重建写法,缺省 `"legacy"`。内联源(`intern_payloads = False`)实测有序或乱序都可翻 `"batched"`,不需名单,翻前旧/新写法各重建一遍逐键对拍(`scripts/epoch_diff.py --v4 --v6`);乱序流不开 `records_sorted`(追加条件「新键 > 库中最大键」对乱序无红利)。另有一个特殊值 `"legacy_synced"` = legacy + 暂存库每批提交同步落盘(打开参数 sync=True/metasync=True/map_async=False,其余逐位同缺省),产物与 legacy 逐字节相同;目的是把 writemap 文件脏页钉在单批以内压 K3′ 峰值,代价是每批多一次落盘,现役只有 rir_abuse 声明;用时必须带 K3′ 小票,不接受无读数翻写法。字典化源原则不翻,要翻须进 `backend/ipdb/_sources/_base.py` 的 `_BATCHED_DICTIONARY_ALLOWLIST` 并量 payloads 条数(守卫 `backend/tests/source_infra/test_batched_write_mode_guard.py`;回退时内联源直接删属性即可,白名单成员还要同步删名单条目,否则守卫规则②红)。
   - `publisher` — the operating organization behind the feed; empty means
     the source name. A `publisher` different from the source name must be
     used by at least two registered sources; with only one, write it equal
     to `name` and put the organization in `attribution.name`. A violation is
     a startup `RuntimeError` naming the source
     (`_registry._publisher_table`), not a warning; and when the attribute is
     left empty on a source that shares a publisher with another one, the
     same-publisher merges (the keyed scorecard's same-operator grouping, the
     `same_publisher` grouping in domain / url / hash lookups) silently do
     not happen.
   - `has_keys` / `key_types` — only for sources whose rows also carry
     domain / url / hash values (the 带证据索引的源 section in Phase 1).
     Declare both together or neither: `has_keys = True` without
     `key_types` (or the reverse) is a `TypeError` at class creation
     (`SourceBase.__init_subclass__`, #1371); `key_types` is a subset of
     domain / url / hash in that fixed order. IP-only sources declare neither.
   `_validate.py` enforces this contract at startup: unknown `category`, out-of-range `reliability`, or unknown `authoritative_for` field → `RuntimeError` naming the source.
   **Owner sign-off, one rule across the four declaration knobs** (#1060 review): a new source's `reliability` / `provenance_tier` / `honeypot_methodology` / `infra_noise_filter` list membership merge only after the owner signs off — the PR body carries a dedicated section listing all four values, so the sign-off is one read (point rulings: the #544 reliability note and the #531 filter-list contract above). The four-value section states the starting reliability and, when it is 0.5, which no-vote condition applies (`doc/SOURCE-ADMISSION.md` §1.4).
7. **Per-row evidence — pick the right path (commit idiom as of `f4db2169`):**
   - **New source** → `Source` subclass: `harvest()` yields per-row
     `Evidence(last_seen=..., reporter_count=..., ...)`; the base `rebuild()`
     groups evidence per CIDR with full-evidence dedup. This is the standard,
     most-supported path.
   - **Upgrading an existing `IpListSource`** without switching bases (e.g.
     spamhaus keeping its `;` tail) → override `rebuild()` (archetypes §3b).
     Don't reach for the override on a new source — it re-implements the base's
     parse loop by hand.
   - **Commit tail inside an overridden `rebuild()` — two current idioms**
     (do NOT hand-write the six reader/flag/covered setters, and do NOT call
     `rebuild_lmdb` directly):
     - records materialized in memory (≤ a few hundred k) →
       `commit_dual_family(self, records, cov4=..., cov6=..., progress=...)`
       — anchors: spamhaus / abuseipdb / blocklist_de.
     - millions of rows (OOM discipline; ip2proxy 686 MB RSS precedent) →
       zero-arg `factory` generator + `rebuild_dual_family(factory, ...,
       covered4=Auto, covered6=Auto, covered_setter4=..., covered_setter6=...)`
       — anchors: ipinfo_lite / firehol (per-list classification + streamed
       big list merging into an in-memory acc for the small lists). The factory
       is invoked twice (v4 + v6 pass);
       per-pass re-parsing is the accepted CPU-for-memory trade.
     The `on_commit=self._set_reader4` rule in Phase 4 applies ONLY to a
     direct `rebuild_lmdb(...)` call — both idioms above already bind it.
8. **Scheduling & memory constraints:**
   - Never call `rebuild()` from `load()` or `__init__` — the UpdateManager
     queue owns rebuilds (parallelism governed by `IP_RADAR_UPDATE_CONCURRENCY`).
   - Big single-evidence geo/asset sources (millions of CIDRs) set
     `single_evidence = True` so `rebuild()` streams records into
     `rebuild_lmdb()` instead of accumulating a full dict (accumulating pushed
     ip2proxy to a 686 MB RSS peak before the flag existed).
   - `download()` must treat a 200-OK but empty/unusable payload as failure —
     an error page would overwrite the raw data file, and from then on every
     rebuild fails the zero-records guard (stuck on the old epoch while
     `health()` reports fresh) and the first-ever build would commit an empty
     DB. Validate content before the atomic write (model: abuseipdb's JSON
     `data[].ipAddress` guard). Since #1164 the base `Source.download` runs
     an overridable `validate_content` (default rejects blank bodies and
     HTML error pages) — every new source must give it a record-shape
     override; a bespoke `download()` still needs its own guard. This rule is enforced by
     `backend/tests/source_infra/test_harvest_implies_download.py`; a source
     that genuinely does not need its own `download()` registers in that
     test's exemption table with a reason and a ticket number. Since #1281:
     a single-file source that streams straight to `_path` must override
     `validate_content` (never call `download_file(..., validate=…)`) —
     exemplar `voipbl.py`; a bespoke multi-file `download()` may pass its
     own `validate=` closure but must NOT override `validate_content`
     (nothing on the bespoke path calls it) — exemplar `netlas_free_iocs.py`.
     Since #1865 (step 3, A3): `validate_content(self, lines)` receives a
     re-iterable line sequence (`ipdb._sources._textlines.FileLines`;
     each iteration re-reads from the file head, chunked decode, rows ==
     `read_bytes().decode("utf-8", "replace").splitlines()`, plus
     `lines.size` = file bytes and `lines.head(n)` for log previews).
     Never read the whole file in an override — iterate `lines` lazily
     (a 214 MB feed must not land in memory during the download guard);
     `super().validate_content(lines)` re-reads from the head, which is
     intentional (first/last ordering conventions are unchanged).
     Exemplar: `voipbl.py`.

You're done implementing when the file imports cleanly and `fields`/`name` are
set — discovery will pick it up automatically on next load.

## Phase 4 — Verify (Route B; Route A verifies inside its own steps)

Route A's verification is the Route A section's steps 2–3 (`--validate`, the "Added" rescan status, the header-check and dropped-row logs), the shared governance gates from Phase 1, and — for a public in-repo declaration — the registration tail in Route A step 5; there is no source module, so no per-source pytest here.

**Always write a test.** Mirror the existing per-source tests in
`backend/tests/sources/`:

- write a representative sample file to `tmp_path`
- `s = YourSource(data_dir=tmp_path)`
- assert `s.rebuild()`'s return and `health().record_count` — but read the fine print, it differs by base: **CsvSource** — `rebuild()` returns distinct CIDR keys, `record_count` carries total evidence rows (two rows on one CIDR = 2 rows, 1 key; assert both); **Source subclass** — both equal the distinct-CIDR key count (the accumulator dedups); **IpListSource** — one record per non-comment line with no dedup, so duplicate lines inflate the count (dedupe your data file or your expectation). (A **fresh instance's** `load()` re-opens the same env — don't call `load()` on the instance that just rebuilt: it would open a second env handle, convention 7.)
- assert `s.query("<ip>")` returns the expected shape — including the routing
  you declared in Phase 1 (`native_categories` present for typed feeds; **no
  `extra.native_type`**)
- assert a row you intend to drop is dropped (below threshold, wrong type)
- assert a coverage claim against a **fixed sample outside the code under test** (an upstream vocabulary snapshot, real sample rows) — never compare a constant under test to itself; such a test can never fail. Counter-example: PR #1060's vocabulary-coverage test asserted the source's own `_MAP` against itself and could not go red however wrong the mapping got.
- ☐ **Metadata declared in-file** (Phase 3 step 6): your source file carries `category` / `reliability` / (if authoritative) `authoritative_for` / `infra_noise_filter` class attrs; startup passes (no `RuntimeError` from the metadata contract) and the `infra_noise_filter` declaration-contract test passes (#531: explicit declaration required, default is ON for new sources).
- ☐ **data_license / attribution declared with evidence** (Phase 3 step 6, license gate): `data_license` value is in the `scripts/check_data_license.py` closed set (owner-exception `unknown` / `…-Pending` + follow-up ticket only), and the comment next to the declaration (class attribute) carries the verbatim terms quote + URL + verification date + verifier (#1651); `python3 scripts/check_data_license.py` passes from repo root.
- ☐ **Directory sources must also run** `python scripts/audit_same_start.py --sources <source-name>` **from the repo root** (it lives in `scripts/`, not `backend/`; same-start CIDR conflicts). Output `ERROR no raw file` (exit code 1) means the source was **not audited** — the gate is red, not a pass; a raw file over `--max-raw-bytes` (default 1 GiB) is also exit 1. If the raw file lives outside the default `backend/data`, pass `--data <data-dir>` (`--data` overrides `IP_RADAR_DATA_DIR`).
- ☐ **LMDB test hygiene (convention 7):** never hold two source instances open
  on the same LMDB base in one process — close the old reader
  (`s._reader.close()`) or drop the instance before constructing the next.
- ☐ **带证据索引的源:合入后五处手工登记**(只对进仓内的公开源;数据目录的私源一处都不欠——
  它们不计公开源数,这些登记面也看不到它们)。声明 `has_keys` 并建库后,
  `--keyed-scorecard` / `--keyed-overlap` / `--keyed-ablation` 的池自动纳入,这三条不用登记
  (也不进 `--demand` 和 `--exclusive`)。以下五处**不会自动发生**,逐处勾:
  1. **`publisher` 类属性 + `SAME_OPERATOR_META`**(`backend/ipdb/_eval/keyed_evidence.py`)。
     组来自源类的 `publisher` 声明(`_registry._apply_publishers` 灌表,`same_operator_groups()`
     读表);同一出版方的第二个源算不算一个证人由所有者裁,裁决状态手工写进
     `SAME_OPERATOR_META`。漏写 `publisher` = 记分卡不归并,同一家算两个证人。
  2. **要 API 密钥才能下载的源**(与有没有域名 / URL / 文件哈希行无关):在
     `ops/agent-v2/bench/add-domain/keyless-rules.json` 加一行(`name` / `env` / `reason`);
     `gen-universe.mjs` 双向断言名单每条都在名册里、源文件真的读那个环境变量。只登记一次,
     不重冻考题宇宙(所有者 2026-12-10 裁)。
  3. **手册双语的源名单句**:每份手册两处——「带域名 / URL / 哈希行的源」名单句和「带证据
     索引的源」句——数量与名单一起改。四句登记在 `scripts/copy_sync_roster.json`(即 `scripts/check_copy_sync.py` 的名单数据文件);
     (`keyed-roster-sentence-zh` / `keyed-roster-sentence-en` /
     `evidence-index-sentence-zh` / `evidence-index-sentence-en`),句子的措辞
     (名单本身)改了要连这四条的 `literal` 与 `literal_re` 骨架一起改(schema 用
     fullmatch 验骨架覆盖整条 literal),否则文案同步门红;只改
     数字不用改 `literal`——数字槽由条目的 `literal_re` 骨架与
     `check_source_counts` 的派生腿管(双语同步改数后门仍绿)。附录源表那一行是普通登记尾(Route A 第 5 步),
     由 `scripts/check_source_counts.py` 守。
  4. **静态对照清单 `backend/ipdb/_eval/keyed_control.json`**:不随池自动再生。新源合入后在
     生成它的镜像目录上重生成一份(`python -m ipdb._eval.gen_keyed_control --mirror <镜像目录>`,
     `--check` 只比各类型清单的成员)。不重生成,池变了(撤源、改收录口径)之后对照闸
     (`run_overlap_probe` 的对照段,`ControlAbort`)可能命中不足,`--keyed-overlap` 直接退 2、
     不出读数。
  5. **人工核对 `backend/ipdb/_eval/key_verdicts.jsonl`**:轮到新源那一格时,
     `backend/ipdb/_eval/key_verdict_worklist.py` 会直接报「源 … 不在出处列小表里」——先在
     `REFERENCE_EXTRA_FIELDS` 给它的出处字段加一项(出处不在索引证据 `extra` 里的,得照
     threatfox 另写取法);哪个月轮到由 `DEFAULT_CELL_ORDER` 决定,`--order` 可改。裁决行走
     `key_verdicts.append` 追加,不改旧行。
- if your source overrides `rebuild()` and calls `rebuild_lmdb(...)`
  **directly** (rare — prefer `commit_dual_family` / `rebuild_dual_family`,
  see Phase 3 step 7), the call must carry
  `on_commit=self._set_reader4` (or `self._set_reader6`): the callback is a
  required argument and hands over the env and the disjoint flag as one
  pair (#646), so a missing or partial hand-over cannot compile.

Then run, from `backend/`:

```bash
.venv/bin/python -m pytest tests/sources/test_<name>.py -q       # your source's test
.venv/bin/python -m pytest tests/source_infra/ -q                 # it registers + has the right shape. The new source
                                                                    # also needs one line in the probe manifest
                                                                    # ops/pipeline-core/feeds.txt, or an entry with a
                                                                    # reason in that test file's exemption table (#456)
.venv/bin/python -m pytest -q                                     # full suite — after adding a source the three pinned test files go red first; rerun after the --fix line below
python3 ../scripts/check_source_counts.py --fix   # 源数字门(ADR 0018)的写盘面:文档源数、声明源的手册附录行、metadata 快照行、发现冒烟计数、infra_noise_filter 申报名单、DbStatusBar 夹具派生数、主检出的 CODEMAP 头句都由它写;收尾重出 README 管线 SVG(没 node 会给人手行);收尾再比一遍,还红的逐条处理(值的变化、撤源留下的行、feeds.txt 行都是人写)
python3 ../scripts/check_source_counts.py && python3 -m pytest ../scripts -q   # 上一行跑完后这里应当是绿的;还红 = 漏了人写的那几样,CI 有同款门(2026-11-22 判例:九连加源没同步文档,CI 红了四天)
python3 ../scripts/check_source_counts.py --scan-verbose               # the same gate's repo-wide layer (#457): every
python3 ../scripts/render_social_preview.py   # 社会预览图重出(assets/social-preview.svg → .png):SVG 里的公开源总数被上面那道闸改过后,PNG 必须跟着重出,否则 GitHub / 社交平台拿到旧图(2026-12-05 判例,PNG 停在 11-25 的旧数)
                                                                       # '<N> sources / feeds / <N> 个源' literal in the repo must
                                                                       # match the registry; a phrase that is not a total goes
                                                                       # into the script's exception table, with a reason
                                                                       # 闸红还有一腿:文档仓 docs/CODEMAP.md 的源总数(#1561)——
                                                                       # 该仓不入主仓,工作树与 CI 检出里都没有,闸不扫它、绿了
                                                                       # 也不代表对上了;只有主检出(docs/.git 在场)才会红,
                                                                       # --fix 在那里收尾会把它一并写齐。工作树里跑闸后对着主
                                                                       # 检出的现跑输出把 CODEMAP 的「N 个公开情报源(免钥 X /
                                                                       # 带钥 Y)」改齐(review-1567 P2 订正措辞)
# GitHub social preview image (repo Settings → Social preview) is a hand-made
# upload with the source count baked in; the repo has no script for it. When the
# total changes, ask the owner to re-export it (2026-12-05: image still said 70
# in the 72-source era; owner ruling Q9) — the gate above cannot see it.
```

(In a git worktree, use the main checkout's interpreter absolute path — the venv does not travel with worktrees.)

- ☐ **Ops frozen bench surface — keyless sources only** (#1060 review: CI `ops_unit` went red 4 tests when this was skipped). Once a keyless source joins the probe-question universe, the frozen bench artifacts must be regenerated or CI's `ops_unit` job stays red: regenerate `ops/agent-v2/bench/add-domain/data/universe.jsonl` and `ops/agent-v2/bench/rrsi-domain/data/split.jsonl`, update the roster numbers in `ops/agent-v2/bench/rrsi-domain/gen-split.mjs` and `ops/agent-v2/bench/rrsi-domain/rrsi.json`, and update the pinned numbers in the three test files `ops/pipeline-core/tests/lib-sh.test.mjs` / `ops/agent-v2/tests/rrsi-domain.test.mjs` / `ops/agent-v2/tests/rrsi-split.test.mjs` — worked example: PR #1023 (squash commit `779dacd8`). A keyed source registers once in `ops/agent-v2/bench/add-domain/keyless-rules.json` and does NOT re-freeze the universe (owner ruling 2026-12-10). Verify with `cd ops && npm test`.

**Manual appendix source tables** (moved out of the READMEs on 2026-12-07): the same gate also checks that the three source tables under "Appendix: Data sources and acknowledgements" in `doc/MANUAL.md` and "附录:数据源清单与致谢" in `doc/MANUAL.zh-CN.md` (Threat Reputation / 威胁信誉, Geo & ASN / 地理与 ASN, Network Assets / 网络资产) list every public source by name, with no extra or duplicate row. A new source therefore needs one row in each manual appendix: first cell = the source name (`*` after the name marks an aggregator), then the provider link, a one-line "Contributes", and `🔑` when it needs a key. The automated lift (`ops/agent-v2/add-lift.mjs`) writes that row without `🔑` and `*` — add both by hand when reviewing its PR. A declaration's row is written by `python3 scripts/check_source_counts.py --fix` (#2013); it writes no `🔑` / `*` either — add both by hand. A Python source's row is yours to insert (the lift does it for you). On 2026-11-25 three add-source batches (#359, #360, #397) were found with every count right and these rows missing — that is the shape this layer catches.

**Wording, for anything that lands in the repo** (docs, code comments): the source-count gate scans the whole repo and reads every `<N> sources` / `<N> feeds` / `<N> 个源` as a claim about the total, so it fails unless the number matches the registry. To say a change *added* sources, write `为 N 源补…` or `N new feeds`, not `补 N 个源` or `added N sources`. Approximations (`~N sources`, `约 N 个源`) pass. Every other figure you write in docs and comments follows the same discipline: percentages and row counts carry their measured source and date (PR #1060's docstring claimed 'about 0.3% of rows' with no measured source). The keyed-source table in `README.md`'s Quick Start lists which env vars the keyed feeds share — update it only when key sharing changes.

The full suite has **known unrelated failures that drift run to run**:
a scheduler status-endpoint flake ×2,
`test_spa_fallback` ×2 (needs built frontend assets — always fails in a
fresh worktree), and a load-sensitive cluster (`test_api_tasks` batch,
stream/batch pool, lookup-error, main-routes) that flakes under parallel
load and often passes on re-run — if it persists, don't chase it by hand:
prove it pre-existing with the baseline diff below. Don't trust hardcoded counts: take a fresh baseline on your tree
before your change, diff after, and re-run once before chasing anything —
only a failure that is new vs your baseline AND survives a single-test
re-run is yours.

Finally, sanity-check the lifecycle by hand:

```python
from ipdb._registry import _sources
s = next(s for s in _sources if s.name == "<name>")   # discovery found it?
print(s.health())                                      # loaded/stale sane?
```

若跑模型套件(`python -m ipdb._eval --model`):模型的冷启动语义 = 同池基准(新源无独立印证记录属预期,不降分)。

**物化生效性哨兵(Q18,spec §3.2)——收录前最后一关。** 上面的测试只证明源模块对手工样例的行为,不证明物化后的引擎真的能看到数据。跑编排脚本一次走完:离线驱动唯一写路径 `download() → rebuild()` → 从源自身原始文件采 20 个已知成员回查引擎(threat:须由**本源自身**具名指控,他源回声不算;asset:须带本源 AssetStatement;geo_asn:标量轴 N/A → 键集 coverage 口径)→ 给出 gate 提示与 epoch 清理/回滚指引(旧物化产物保留至 gate 过后再清,脚本不自动删除):

```bash
bash scripts/materialize_source.sh <name>        # fetch→rebuild→sentinel;哨兵不过=不进 gate
```

**物化内存预算门(#1864,判据见 `doc/SOURCE-ADMISSION.md` §1.7)——同一脚本内自动量,不用另跑:**驱动段与哨兵段各被 `scripts/mem_ticket.py` 采样,判线数 K3' = 匿名页与私有脏页取大再加共享脏页(不可回收内存,2026-12-24 所有者裁判线改 K3',rulings 2026-12-24 条目 Q3/#1973;VmHWM = 内核常驻峰值,文件映射页算在内,照量照记只进台账不判)。超过每源预算(缺省 500 MB)→ 脚本以**独立退出码 4** 拒绝生效(与哨兵红的 rc=1 分开);量具自身量不到(树内非 shell 进程未被读到过(comm 属 {bash, sh, dash, zsh, ash} 的不算;按进程身份判不按树位置判,bash 对 -c 最后一条简单命令的 exec 优化会让根就是工作进程,#1868 第五/六轮判据)/ smaps_rollup 读不到,#1868 P1-A)→ 独立退出码 5 同样拒绝生效(fail-closed,#1868 P1-2),小票 JSON 落 IP_RADAR_MEM_TICKET_DIR 指的目录(缺省 <DATA_DIR>/mem-tickets/),读数贴进 PR。**新源合并前必须量过一次(2026-12-23 所有者裁)**:没量过不合;峰值超 500 MB 的源挂起,走『先改建库方式压回线内』或『所有者裁一条实测峰值上浮 5% 的限额进 `LIMITS`』两条路,判据见 `doc/SOURCE-ADMISSION.md` §1.7「合并前量内存」。各源自己的上限在 `scripts/mem_ticket.py` 的 `LIMITS` 限额表(只许变小;新源缺省不进表,越线走上面两条路);`IP_RADAR_MEM_BUDGET_MB` 可整体覆盖(0 = 关闸,普查用)。全池台账:文档仓 `reports/2026-12-22-mem-budget/pool-table-1868.md`,每批加源收尾用 `scripts/mem_pool_survey.py` 重跑。

哨兵 20/20(geo_asn 为 N/A+coverage)后跑接入关(地理类源书面免这一关和下一关的语义矩阵闸,PR 正文写一行,`doc/SOURCE-ADMISSION.md` §1.9),gate 报告附 PR(人裁终局):`cd backend && IP_RADAR_EVAL_ENV=gate IP_RADAR_DATA_DIR=<repo>/.eval-gate-mirror IP_RADAR_EVAL_DIR=<主检出>/backend/data/eval python -m ipdb._eval --gate <name>`(#1754 起 gate 报告根不再随镜像 DATA_DIR 派生,不显式设会落进镜像目录、被下一次 sync 的 --delete-after 清掉,必须与 --assets-dir 同指主检出)。worktree 跑 gate 的姿势(2026-11-22 三源批判例):镜像留在 worktree 自己的 `.eval-gate-mirror`(候选物化同处),但 `--assets-dir` 必须显式指主检出 `backend/data/eval/assets`(哨兵/锚集等静态资产在主检出;不传则 NO-LAYER 空转产废报告,三源批曾产三份废弃报告才定位)。gate 实跑协议:测量数据目录必须指向 `.eval-gate-mirror` 同步出的镜像目录(monthly_eval.sh run_step 同款接线——不设 IP_RADAR_DATA_DIR 会读本地 dev 数据,现在会拒跑 rc=3);候选物化也落同一镜像工作副本(`IP_RADAR_DATA_DIR=<repo>/.eval-gate-mirror bash scripts/materialize_source.sh <name>`);`--gate` 的前置 sync 自动保留候选文件(`--exclude=<name>` / `<name>.*`,与候选豁免同口径;仅覆盖 filename==name house style 源,filename≠源名的老源会被 gate 以 rc=3 拒绝,不支持镜像流),镜像内**其他**本地改动(非生产、非候选)仍会被 `--delete-after` 清除。

**接入关(Q4,spec §3.1)——哨兵过了才是硬门,gate 报告必附 PR。** gate 两问分报分节作答:①candidate-stratum 自域判别力(verdict 8 态 + 去源对比指标族——候选自己行不行)②四层源池净影响(ON/OFF 同测试集同 run_seed 的配对 delta——加进源池搬动了什么);两问各答各节,可拆着下结论(演示 B 判例)。报告「强制人裁」节的每一行 mandatory_review 旗标(基础三态 NEGATIVE/MIXED/NO-DATA + S1 疑似抄答案(测试集污染) / S2 好得可疑 / S3 重合度(OC)≥0.9 / S4 层 delta 显著恶化)= PR 人裁清单项,逐项处置留痕;触发集只升旗不自动动作(声明 r:测量建言,人裁终局)。跑 gate 前镜像 epoch 失配会拒跑(rc=3,S7 fail-closed)。gate 语义全景(共识测试集装配两场景 / OC 敏感带 / 同批串行纳入)见 manage-intel-source 的 `references/eval-harness.md`(gate 语义节)。

**语义矩阵闸(ADR 0003,2026-10-19 起接入关第三节)——gate 过后、PR 前,候选镜像上跑一次矩阵扫描**(地理类源书面免,见 `doc/SOURCE-ADMISSION.md` §1.9):`cd backend && IP_RADAR_EVAL_ENV=gate IP_RADAR_DATA_DIR=<repo>/.eval-gate-mirror python -m ipdb._eval --matrix-scan`。看的是:候选有没有把**新的残差指控**带进非法格(当前 parked 基线 = 6 格:infra×{malicious,suspicious}×{score,stix,UI},涉 tweetfeed/malicious_ip/firehol-ip2proxy/danmeuk_tor/cps_collected_iocs)。证据栏出现**候选源名** = 新违例 → PR「强制人裁」节加一行(处置 = 接受 park 或撤源;格不动——矩阵语义与源生杀分治,判例 cps_collected_iocs 波 3)。rc2 但证据栏无候选源名 = 既有 parked,不算新账。命令不带 `--assets-dir` 时用缺省资产根 `_ASSETS_ROOT_DEFAULT`(主检出 `backend/data/eval/assets`);在工作树里跑而工作树没这份资产时四层全 NO-LAYER = **空扫退 3(#1497,violation 0 不是读数)**——带 `--assets-dir <主检出>/backend/data/eval/assets` 重跑,**不要用 `--allow-empty` 过闸**。资产格与 consensus archival 已合法化(2026-10-19 案二/案三),不因候选变。

**谁跑哪些门(#1060 评审补,2026-12-11)。**上面的物化哨兵 / 接入关 / 语义矩阵闸 / `--exclusive` 重合实测这四样(地理类源免中间两样)要同步生产镜像(ssh + rsync)和全量数据,外部贡献者与发布者本地跑不了:作者把测试、文档、数字三面做齐;维护者跑这四样,并把结果贴进 PR。PR 来自发布者本人(feed 运营方)时,PR 正文必须写披露(先例工单 #1039);许可页面、配额、UA 约定由维护者复核;评估里的同运营方归并照现有规矩(`republishes` 声明 + 评估侧 republish 闭包)。独占率(`--exclusive` / `--keyed-overlap`)按 `doc/SOURCE-ADMISSION.md` §1.7「独占率量法」量:能算全量的算全量,只能抽样的抽到 95% 置信误差 ≤ ±2 个点(约 1800–2400 个键);「抽 300 个」已作废(2026-12-23 所有者裁)。

## 加/撤源收尾人写清单(加源与撤源合入前后都要过一遍)

机器能算的面都归 `python3 scripts/check_source_counts.py --fix`(堆二写集):它收尾先打印动态 hand list——本次跑完仍红的比对错——再追加打印下面这些面的固定提醒。这一节是那些「真要人写 / 人裁」收尾项的单一主人,一条一句写「什么时候要碰它」;已有细账的条目指回原处,不抄第二份。编号大体沿用设计稿 `docs/reports/2026-12-28-arch-review/design-admission.md` 第二部分「堆三」表:8 并了设计稿 8+9,9 另作指路。

1. **源本体与声明**(`backend/ipdb/_sources/` 与 `backend/ipdb/sources.d/` 里的源文件、声明):这就是加 / 撤的源本身,永远人写。
2. **`backend/tests/source_infra/test_registry_roster.py`**:它自身就是闸、运行时从登记表派生,加退源不用改;列在这里是提醒——它红是「源集合变了」的预期绊线,不是要你去改它。
7. **事故回放链**(`backend/ipdb/_eval/incident_replay.py` + `backend/ipdb/_eval/quality_contract.json`):历史证据链,撤到它点名的源时才改(合成子类先例见工单 #760)。
8. **许可裁决面**(`backend/ipdb/_registry.py` 的 `_LICENSE_DISABLED`、`backend/ipdb/_stix_model/_stix_export.py` 的 `_EXPORT_EXCLUDED_SOURCES`):逐源许可裁决写在代码里,是决定本身,机器代写不了;撤源时顺手摘名(两处注释已写口径)。
9. **撤源断链五步**:指回 `doc/SOURCE-ADMISSION.md` §3.3 的五步单子,不在此抄第二份;其中的许可摘名就是上一条。
13. **`ops/pipeline-core/feeds.txt`**:免钥源进考题宇宙时加一行(或在测试的豁免表登记);人工清单,头注写了自动扫会把首页 URL 混进来伪报冻结,所以人写(兜底:Phase 4 命令块的 source_infra 测试,#456 豁免表)。
14. **ops 冻结面**:免钥源进考题宇宙后跑 `node ops/agent-v2/refreeze.mjs` 重冻(universe / split、`gen-split.mjs`、`rrsi.json` 名册数、三份钉测试)——一条命令,但「何时跑」是流程决定;细账见 Phase 4「Ops frozen bench surface」块。
15. **`ops/agent-v2/bench/add-domain/keyless-rules.json`**:带钥源只登记这一行(`name` / `env` / `reason`),一次即可、不重冻宇宙(所有者 2026-12-10 裁);带证据索引源的五处手工登记(publisher + `SAME_OPERATOR_META`、手册双语句、`backend/ipdb/_eval/keyed_control.json`、`backend/ipdb/_eval/key_verdicts.jsonl` 等)同见 Phase 4「合入后五处手工登记」☐ 块。
18. **社交预览 PNG + GitHub About**:PNG 要专用 venv 重出再在 repo Settings → Social preview 手工上传;About 由 `scripts/merge_pr.py` 收尾经 `scripts/sync_github_about.py` 尽力同步——机器到不了 GitHub;细账见 Phase 4 命令块注释。
23. **`auth.db` 里每个 API key 的源集合**:管理员按 key 勾选(私源保密设计的一部分),不自动扩;新源合入后到 Admin → API Keys 逐 key 补勾(Route A 第 4 步)。
25. **名册节**(`backend/ipdb/sources.d/README.md` 的「存量源留代码名册」):数字由 `--fix` 写,行和理由仍人写;过渡说明见该节头注(堆一 #2180 加,写腿 #2190 交付)。
26. **`scripts/test_check_source_counts.py` + 说法级例外表**:只有新增一种文档说法时才碰;通扫红句会自带指路提示。
27. **记录句**(`doc/CHANGELOG.md` 条目、`doc/NEEDS.md` 记录行、`doc/GLOSSARY.md` 历史句):记录性文字本来就该人写;GLOSSARY 的活计数与 README 数字由 `--fix` 写,历史句是纪元冻结事实不跟现值改。
28. **PR 正文四旋钮签核段**:合入 PR 的人裁记录,细账见 Route A 第 5 步的人写列。
29. **README keyed 表**:Quick Start 里的 keyed 源表,只在 key 共享关系变了才改。

## How your Evidence is consumed (read path)

`source.query(ip)` → `route_record()` (unknown keys fold into `extra`) → three paths:

- **Scalars** (`_LOOKUP_SLOTS = SCALAR_SLOTS | {"is_isp"}`: country_code/asn/as_name/ip_range/isp/**city**/is_isp): merged by a fixed strategy — `FactualVoting` for `country_code`/`asn`/`city`, `NamingAuthority` for `as_name`, `RangeSpecificity` for `ip_range` — into one `MergedField` carrying per-source attributions.
- **Threats** (rows with `classification_type`): grouped by type; each group assessed into a `ClassificationAssessment`.
- **Assets** (`is_proxy`/`is_tor`/`is_vpn`/…): collected as pure `AssetStatement`s (no scoring).

Three mechanisms explain why conventions 3 and 6 exist:

- **Verdict is group-precedence, not source-chosen.** Within a classification group, fusion takes the most-severe verdict (`malicious > suspicious > benign > informational`) and flags `verdict_conflict` on disagreement. → Convention 6 is about avoiding conflict noise.
- **Corroboration = ≥2 independent non-aggregator sources with positive coefficient.** Aggregators (derived) and reliability-0.5 (zero-coefficient) sources do not count as votes. One source emitting multiple observations never self-corroborates. → Convention 3 is for evidence preservation, not for inflating corroboration.
- **Confidence decays per evidence by its own `first_seen`.** Evidence coefficient = logit(r) × 2^(−age/60d) — exponential, no grace period, no floor; age = now − that evidence's own `first_seen` (half-life per type via `DECAY_OVERRIDES`, currently empty → every type uses `DEFAULT_HALF_LIFE_DAYS = 60`). A missing `first_seen` skips decay (factor 1.0). → `first_seen` moves the API confidence number; it is not just metadata. Anchors: `backend/ipdb/_logodds.py` (`DEFAULT_HALF_LIFE_DAYS`, `DECAY_OVERRIDES`, `coefficient`, `decay_factor`); GLOSSARY「衰减」.
  Decay reads **`first_seen` only** — the read path never consults `last_seen`. A feed whose timestamp is semantically "last observed" engages decay by double-writing `first_seen` = `last_seen` per row (house precedent: `reportedip.py`, `dataplane.py`).
  When folding multiple rows into one `first_seen` / `last_seen` (min/max across upstream timestamps in mixed formats — with timezone offsets, date-only strings, different separators), **parse the strings into datetimes before comparing**; a lexicographic min/max silently mis-orders mixed formats (PR #1060 review: string-level `min`/`max` over ISO timestamps). Emit the **original upstream string** in the evidence, and pin one test case that mixes all three format shapes.

## Non-negotiable conventions

These each exist because a bug in this repo's history came from violating them.
Most are enforced automatically:

- **`backend/ipdb/_validate.py`** runs at load time and flags: bad
  `classification_type`, unknown `field_map` targets, slot collisions (warn-only).
- **`backend/tests/core/test_conventions.py`** encodes the rules below as tests — if a
  source violates one, CI fails. Mirror its checks when you write your own test.

1. **Preserve raw native values in their canonical home (the three-way rule).**
   Threat raw values → `native_categories`; per-asset native labels → the
   `native_types` dict. The raw value is the only place the un-normalized
   category survives — fusion and the frontend read it. (`extra.native_type`
   was this rule's MMDB-era form; it is dead — never emit it.)

2. **Normalize classification to the controlled vocabulary; unmapped → `other`.**
   Call `_classification.normalize(raw, YOUR_MAP)`. Never pass a raw native value
   through as the `classification_type`, and never invent a new vocabulary term
   to force-fit an edge case — let it fall to `other`. `other` still participates
   in cross-source corroboration; a wrong label does not.

3. **One classification per row, many rows per CIDR.** `CsvSource.rebuild()` and
   `Source.rebuild()` both accumulate a **list** of evidence dicts per CIDR,
   deduped by **full-evidence equality** — two rows with the same
   classification/verdict/malware but different `confidence`/`first_seen`/
   `last_seen`/`comment` are distinct evidence and must both survive. Emit one
   evidence dict per parsed row; don't pre-collapse.

4. **Staleness is the data FILE's mtime, never in-memory load time.** The base
   `health()` computes freshness via `backend/ipdb/_sources/_freshness.py` —
   do NOT override `health()` for staleness, and never use `self._loaded_at`
   (if you base it on load time, every restart re-downloads every source).
   Single-file sources need nothing; directory / multi-file sources only
   override `_data_files()` to return the list of data files, and the base
   takes the newest mtime across them. Example: `blocklist_de.py`
   (see archetypes §3c).

5. **Read your own config in `__init__`; the registry passes only `data_dir`.**
   API keys, enabled flags, thresholds — all from env / args in your constructor.

6. **Emit a stable `verdict`** (typically `"malicious"` for threat feeds).
   Fusion assigns deterministic verdicts; a source flipping verdicts per row
   breaks that.

7. **`load()` never rebuilds; `rebuild()` is the only write entry; never
   double-open the same LMDB env in one process.** In tests, close the old
   reader (`s._reader.close()`) or drop the source instance before constructing
   a second instance on the same base — `query()`'s reopen-retry covers the
   cross-thread rebuild case, not two live envs in one test.

8. **Any change to an existing source's URL / filename / parse shape lands a
   CHANGELOG `feed-change:` entry.** IntelMQ codifies feed moves as versioned
   migrations (upgrades.py); our equivalent is the CHANGELOG trail — old URL →
   new URL + reason + date, one line. The runtime redirect tripwire
   (`warn_if_redirected`) surfaces upstream moves early; this entry is where
   they get recorded when fixed.

## Pitfalls (real bugs from this repo's history)

- **Emitting `extra.native_type`** — dead convention; use `native_categories` /
  `native_types` (convention 1 / the three-way rule).
- **Calling `rebuild()` from `load()` / `__init__`** — breaks the UpdateManager
  queue contract and can double-open the env (convention 7).
- **Double-opening the env in tests** — two instances on one base → LMDB
  lock/visibility weirdness; close first (convention 7).
- **Force-fitting an unmappable category** into the vocabulary instead of
  `other` — convention 2.
- **staleness off `_loaded_at`** → re-download storm on restart — convention 4.
- **Expecting the registry to pass a key** — convention 5.
- **Pre-collapsing rows / one classification per source** instead of per-row —
  convention 3.
- **Directory sources leaving stale files** from an older single-file layout →
  `_cleanup_legacy` pattern (archetypes §3c).
- **A 200-OK error payload** overwriting the raw data file (later rebuilds
  fail the zero-records guard, first-ever build can commit an empty DB) —
  validate before the atomic write (Phase 3 step 8).
- **Filename ≠ `name`** — works but breaks house style; keep them identical.
- **New source not discovered?** Almost always: the class lacks a `fields`
  attribute, or it's imported (not defined) in the module. Check both.

## Where to go deeper

- **`references/source-archetypes.md`** — the selector + exemplar index
  (§1–§3c, §5 field_map). Read it before writing any source.
- **`references/classification.md`** — the `normalize()` contract and how to
  add a per-source `_MAP` (vocabulary itself is read live from
  `_classification.py`).
- Existing sources are ground truth — the archetypes reference names its
  anchor exemplars per trigger; `ls backend/ipdb/_sources/` for the rest.
