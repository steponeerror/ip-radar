# 带证据索引的源接入清单(keyed source checklist)

配合 `SKILL.md` 的「数据里有域名 / URL / 文件哈希的行(带证据索引的源)」一节使用;每项接完勾一格。
**先定路线(#1859)**:两种形状今天声明得出来,先看能不能走声明文件(Route A)——一行一个键(`parser: ip_list` + `key_types`,只许一个类型)和 CSV 一列是键(`csv.keys`,`ip_column` 可省;同一行 IP 与键两处各记一条),写法见 `backend/ipdb/sources.d/README.md` 的「带域名 / URL / 文件哈希行的声明」一节。下面的清单第 2–5 节只对 Python 路线(Route B)适用;第 1 节的类型列取值计数与第 6 节的物化、核对脚本输出、哨兵、接入关与键级重合读数,两条路线都要做。
适用对象:数据里除 IP 行以外还有域名 / URL / 文件哈希的行、要接进证据索引的源。
范本按数据形状挑一个通读:`backend/ipdb/_sources/threatfox.py`(CSV,下载要密钥)、`tweetfeed.py` / `urlhaus.py`(CSV)、`ransomware_live.py`(STIX 包)、`netapi_domains.py`(JSONL,只有域名行);简单基类带证据索引的先例是 `threatcluster.py`(`CsvSource` 子类)。现役名单现场读,不背数:`rg -l "has_keys = True" backend/ipdb/_sources/`。
出处:设计稿 `docs/reports/2026-12-11-678-design-backlog/add-keyed-source/design.md`(文档仓)。

## 1. 研究阶段:类型取值表

- [ ] 拿真实样本,把「声明这一行是什么类型」的那一列去重计数,每个取值写上行数,放进
  Phase 1 输出。只写实测到的取值,不凭文档猜——ThreatFox 那次照文档写了字面 `hash`,
  镜像实测只有 `sha256_hash` / `md5_hash` / `sha1_hash`;类型表长什么样看
  `threatfox.py` 的 `_DOMAIN_NORMS` / `_HASH_ALGOS`(类属性)。
- [ ] 对取值表每一行写去向:进 IP 库(`harvest()`)、进证据索引(`harvest_keys()`,写明用
  哪个归一函数)、丢弃(写理由)。同一行只走一路;一行同时产 URL 和域名的(urlhaus
  那种)在表里写明。
- [ ] 估域名 / URL / 文件哈希各多少行;超过百万行在 Phase 1 输出里点名——收集证据索引时
  全部行先放在内存里(`backend/ipdb/_strkeys/__init__.py` 的 `stage_keys`)。
- [ ] 写明这个源有没有 IP 行。没有的,提前告诉所有者:接入关今天评不了,PR 里写明并请
  所有者裁;地理类源两关书面免(`doc/SOURCE-ADMISSION.md` §1.9)。
- [ ] 带密钥的源照普通源做:自己的环境变量 + 进 `backend/ipdb/_tokens.py` 的 `MANAGED`。

## 2. 声明 `has_keys = True` 与 `key_types`

- [ ] 类体属性区写 `has_keys = True`(缺省 False,见 `backend/ipdb/_sources/_base.py` 的
  `has_keys` 属性)。不写 = `harvest_keys()` 永远不被调用,这些行只在 `harvest()` 里被
  跳过,不报错、不留痕。
- [ ] 同处声明 `key_types`(子集、顺序固定;规则与守卫见 `SKILL.md` 带证据索引的源一节第 2 条)。
- [ ] 基类照数据形状选:`IpListSource` / `CsvSource` 也能带证据索引(现成先例 `threatcluster.py`,`CsvSource` 子类,覆写 `harvest_keys()`);拿不准就照范本走 `Source` 子类、自己写 `harvest()`。

## 3. 「一行 → 证据」只写一段

- [ ] 把列映射提成一个私有函数,`harvest()` 的 IP 行和 `harvest_keys()` 的其他行都调它;
  不许抄第二份——两份会漂。范本:`threatfox.py` 的 `_fields`(一行 → 字段 dict)+
  `_evidence`(dict → Evidence);`tweetfeed.py` / `urlhaus.py` 同款;`ransomware_live.py` 的 `_evidence(ind, parsed, …)`(STIX 指标 → Evidence)与 `netapi_domains.py` 的 `_row_evidence(row, ctype, threat_type)`(JSONL 行 → Evidence)是另外两种形状。

## 4. 写 `harvest_keys()`

- [ ] 按声明的类型列选归一函数,不按值的长相猜:`normalize_domain` / `normalize_url` /
  `normalize_hash`(都在 `backend/ipdb/_keys.py`);类型 → 归一函数的对应表写成类属性
  (范本:`threatfox.py` 的 `_DOMAIN_NORMS` / `_HASH_ALGOS`)。产出的标准写法直接用归一
  函数的返回值,不自己拼;归一函数回 `None` 的行跳过并计数。
- [ ] 文件哈希:先 `normalize_hash`(按长度定算法),再看结果是不是以「声明的算法 +
  冒号」开头;不是就跳过,计入 hash-algo-mismatch(范本:`threatfox.py` /
  `tweetfeed.py` 的哈希分支)。
- [ ] 短行守卫:列数不够的行计数后跳过,不抛异常——收集证据索引先于 IP 重建跑,这里一抛,
  整轮 IP 刷新跟着失败。守卫数取「你直接下标的最大序号 + 1」(范本:`threatfox.py` 的
  短行判断)。
- [ ] 一行产两个查询对象的:URL 和它的域名主机共用同一份证据,一行只建一次;域名只在
  URL 被收下时才派生(范本:`urlhaus.py` 的派生段)。
- [ ] 证据索引不去重:一行证据占一个库键,同一查询对象多条证据各占一条(IP 库按整条证据
  相同去重——两边口径不同,别照抄)。
- [ ] 跑完发一条汇总日志:行数 / 接受 / 拒绝 / 前三名拒绝原因(范本:`threatfox.py` 的
  `harvest_keys` 尾部)。

## 5. 测试两边都钉(先写测试)

- [ ] 测试放 `backend/tests/sources/`,文件名与源同名(`test_` + 源名 + `.py`):夹具十行以内,覆盖 IP 行、域名行、URL 行、
  文件哈希行(每种声明算法各一行)、该丢的行(类型不认识、哈希声明和长度不符、短行)。
- [ ] 断言一:调 `rebuild_with_keys`(从 `ipdb._strkeys` 导入,不是 `src.rebuild()`),IP 库
  和证据索引的 `.count` 各等于夹具里的行数(一行产两个查询对象的算 2)。范本:
  `backend/tests/sources/test_keys_harvest.py`。
- [ ] 断言二:`src.query_key("<标准写法>")` 回来的证据逐字段对上夹具;查一个不存在的回
  `[]`。
- [ ] 断言三:IP 行的证据逐字段钉死(含 `first_seen` / `last_seen` / `extra` 的全部键)。
- [ ] 断言四:该丢的行确实丢了,证据索引的行数里没有它。
- [ ] 断言五:证据索引里一条 `extra.native_type` 都没有。
- [ ] 测试里凡把 `rebuild` 换成假函数的,必须同时把 `harvest_keys` 也换成空迭代,否则会
  往数据目录写真的证据索引(范本:`backend/tests/core/test_api_tasks.py`):

```python
monkeypatch.setattr(s, "rebuild", lambda *a, **k: 0)
monkeypatch.setattr(s, "harvest_keys", lambda: iter(()))
```

- [ ] 跑:

```bash
cd backend && .venv/bin/python -m pytest tests/sources/test_<name>.py tests/core/test_strkeys.py -q
```

(worktree 里解释器用主检出的绝对路径,venv 不随 worktree 走。)

## 6. 验证阶段:核对证据索引与两条哨兵回查

- [ ] 变异至少三发(先提交再变异):①类型表删掉一种类型 → 该类型的行数断言红;②删
  「哈希声明和长度不符就丢」→ 坏哈希断言红;③删短行守卫 → 短行用例红。
- [ ] 物化(脚本已自动走 `rebuild_with_keys` 建证据索引,并断言证据索引指针
  `.strkeys.lmdb.ptr` 为有效整数纪元、打印 `ptr(keys)` 与 `count(keys)`;缺失则跳过哨兵、
  先印回滚指引后非零退出):

```bash
IP_RADAR_DATA_DIR=<repo>/.eval-gate-mirror bash scripts/materialize_source.sh <name>
```

- [ ] 核对脚本输出三样:`ptr(keys)=<纪元>` 在;`count(keys)` 等于日志
  `rebuild … keys committed: epoch=… keys=N` 里的 N;汇总日志
  `keys harvest: rows= accepted= rejected= top=…` 前三名拒绝原因逐个说得通。
- [ ] 哨兵照跑:同时产出 IP 行与域名 / URL / 文件哈希行的源,`--sentinel` 已同时抽
  20 个 IP 与 20 个查询对象回查(输出里 `sentinel:` 与 `sentinel-keys:` 两行都要
  20/20 pass=True);只带域名 / URL / 文件哈希、不带 IP 行的源走查询对象腿。
- [ ] 接入关与矩阵闸照普通源跑(命令见 `SKILL.md` Phase 4;地理类源两关书面免,PR 正文写一行,见 `doc/SOURCE-ADMISSION.md` §1.9)。独占率:IP 行用 `--exclusive`,域名 / 网址 / 文件哈希行用 `--keyed-overlap`(它同时算全量数);两个都量不出来的才在报告里写「不适用」,不拿 0 当读数。
- [ ] 独占率按量法量(`doc/SOURCE-ADMISSION.md` §1.7「独占率量法」):能算全量的报全量数;只能抽样的抽到 95% 置信误差 ≤ ±2 个点(拿不准比例按 2401 个抽),PR 里写明全量还是抽样、样本数、比例。
- [ ] 给现有源补 `has_keys` 的(全新源没有「改前」,跳过):改前改后各重建一次,逐键逐值
  比 + `backend/scripts/bench_lookup.py` 逐字节比,证明 IP 证据没变。

## 已知不覆盖面(截至 2026-12-12)

- 证据索引缓存盘保温:#988。
- 证据索引落后自动补建与排程:#989。
- 镜像对齐闸对 `.strkeys.lmdb*` 一族的真实行为:#990。
- 查询侧对证据索引的缓存:#996。
- 源管理页 / 健康检查对证据索引的可见性:#1002。

## 合入后要手工登记的五处

清单在 `SKILL.md` Phase 4 的「带证据索引的源:合入后五处」☐ 块——文件、函数、哪几条会自动纳入,都只写在那一处;这里不重复。
