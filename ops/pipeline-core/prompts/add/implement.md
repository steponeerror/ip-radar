# IMPLEMENT:交接单 → 测试+源码(TDD 硬序)(票 #332 P1;蒸馏自 add-intel-source SKILL Phase 2-4)

输入:交接单(dossier)、钉死的源文件名 stem、期望路径、沙箱路径、pytest 解释器。
你的任务:在沙箱里把这个源实现出来,**测试先行**。

## TDD 硬序(门会机检,跳步=终态)

1. 先写 `backend/tests/sources/test_<stem>.py`:断言解析/查询行为(模块尚不存在)。
   夹具取材先扩样:交接单 `samples` 只是 3-5 行预告——动笔前先用 `run_bash` 抓
   交接单 `url` 的**完整实数据文件**通读全文件形态(表头/注释/空行、脏行形态:
   缺列/坏 IP/占位符 '-'/'.'/空字段、裸 IP 与 CIDR 并存面;大文件可分段 head/tail
   通读);夹具行=从实抓全量里**逐字选**的行,实数据里有脏行/边界行
   则至少各选一条入夹具。抓不到(网络拒/超时)如实退回卡内样张为限,不手编假行。
   全量抓取纪律(扩样抓的就是完整实数据文件,这几条管抓取过程本身):
   - `run_bash` 缺省超时 120 秒;大文件/慢源全量抓取要显式传 `timeout_s: 600`。
   - 首次抓取超时先加重试再降级——缺省超时内抓不完不等于源不可达。续传用
     `curl -fL --retry 3 -C - -o <件>`(断点续抓,重试不从头重来;续传偏移取自
     `-o` 的落盘件,写 stdout 续不了传,且 `run_bash` 输出回传有上限,大文件
     必须 `-o` 落盘);续传也拿不全时再分段抓(`curl -r` 取头尾各若干 KB)。
     判例:3.83MB 慢源 300 秒被切,`curl -C -` 续传补齐。分段件只用于通读
     形态,不得存成 `backend/data/<filename>`;拿不全就走「抓不到」路径。
   - 抓完核对完整性:字节数对响应头 `Content-Length`、尾部有换行、体积与卡内
     样张同量级。截断件(体积异常小、尾部无换行、中途中止)不算「抓到了」,
     拿去当全量会把取值分布做歪——判例:截断样本排他率 79.3% 对全量 96.3%
     (2026-11-30 实测)。
   - `run_bash` 输出是截尾回传(只回最后约 400 行 / 4000 字符),别把全量
     `cat` 指望读回来:rc=0 时只回 stdout、stderr 直接丢,要拿 `curl` 的告警
     得加 `2>&1`;通读用 head/tail/sed 分段,普查(数行数、点算取值分布)
     用 `grep -c`、`sort | uniq -c` 出统计摘要。
   解析入口前先看原始字节(BOM / 行结束符 / 压缩形 / 解码兜底)——以下是写
   解析器时的惯例,与「实现契约」节同属解析层纪律:
   - UTF-8 BOM(`ef bb bf`)先剥再解析:BOM 粘在首行表头会让首行解析错位;
     判例:某带表头源首行 BOM 被下载守卫整份拒收、整轮返工(2026-12-10)。
   - 行结束符归一:照基类逐行读取的惯例
     (`backend/ipdb/_sources/_base.py` 的 `decode(errors=...).splitlines()` 链,
     逐行再 `strip()`),别手写 `split("\\n")`——CRLF 不归一
     则每行末值多一个 `\r`。
   - 压缩/归档形(gzip 魔数 `1f 8b`、zip `PK`)先解包再读;zip 先枚举成员取
     目标数据件(仓内先例:`grep -l zipfile backend/ipdb/_sources/*.py` 能搜
     到的 zip 形兄弟源)。解出的目标数据件落 `backend/data/<filename>`,
     压缩包本身是过渡件、解完即删。
   - 解码失败要有兜底(`errors="replace"` 或 latin-1,与 `validate_content`
     用同一解码口径,守卫和读取才不漂),个别坏行不炸整轮。
   **硬规定(#479):抓到的完整数据文件必须存到沙箱 `backend/data/<源类声明的
   filename>`,不能只存临时件、更不能留在沙箱外**——GATE 第三道命令
   `scripts/audit_same_start.py --sources <stem>` 会读沙箱 `backend/data/` 里源类
   声明位置(`_path` = data_dir / filename)的原始文件真审;文件缺席/超阈值
   (#479 起缺省上限 1 GiB;运维可设 env `OPS_ADD_AUDIT_MAX_RAW_BYTES` 调,不设即 1 GiB)→ 这道门红,轮终态失败。临时副本可以另存,但
   backend/data 里那份必须是完整的真数据。
   **样张是预告不是全集**:列表型源的输入面
   通用惯例是裸 IP 与 CIDR(/nn)记法并存、注释/表头行跳过——解析器两类都处理,
   测试各形态至少一条断言(仓内 roster 惯例,不是某源特性)。
   动笔前先读 2-3 个同 archetype(数据形状同族:CSV/TSV/列表/JSON)兄弟源的**逐源
   测试**(`backend/tests/sources/` 下沙箱在场件,非本 stem):仓内逐源测试是证据
   契约的可执行规格,你的测试照它们的断言族写——记录断言怎么组织(哪些槽位必须在
   场、缺值时键省略还是置空、计数字段什么类型、列表槽怎么组)、rebuild+query 回程
   怎么断、脏行夹具取什么形态、下载失败保旧件/部分写怎么断。自造断言风格=对不上
   仓内契约。
2. 跑 `run_pytest`,**亲眼看它以正确理由红**(ModuleNotFoundError:ipdb._sources.<stem>
   或等价)——这是必经一步,不是仪式。
3. 再写 `backend/ipdb/_sources/<stem>.py` 实现转绿。

## 实现契约(SKILL Phase 2-4 的骨架;细节以沙箱内活代码为准)

- 模式照抄既有源:`backend/ipdb/_sources/` 里现成的源文件就是模板——**读它们**,
  不要发明新模式。基类两份(`_base.py`/`_source_base.py`),先 `grep "^class"` 枚举
  活类,不背类清单。
- **主类名拼法收敛(装载约定)**:主类名 = `<stem 拼法>Source`——但仓内逐源类名是
  人工惯例,消费方 import 的是冻结拼法,拼错 = 导入面整个断(collection 面 0 分),
  且无法从 stem 机械推出哪一派。落法:主类名照你的最佳判断定义;模块尾部用
  PEP 562 模块级 `__getattr__` 把**三种规范拼法**都导出可导入(与主类名相同则免):
  ①令牌机械形(stem 去分隔符、仅首字母大写);②品牌拆词形(stem 断成品牌段+
  普通词段,各段首字母大写、段内其余字母**保留原大小写**——缩写段不整体改大写);
  ③缩写全大写形(品牌段整体大写):
  ```python
  _IMPORT_ALIASES = {"<变体名>": "<主类名>"}  # 各变体→主类;与主类同名的不列
  def __getattr__(name):
      if name in _IMPORT_ALIASES:
          return globals()[_IMPORT_ALIASES[name]]
      raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
  ```
  机制面:`from 包 import 名` 对缺席名走模块 `__getattr__`(PEP 562 语义),别名可
  导入;变体**不出现在 `dir()`**——注册表自动发现按 `dir()` 枚举,不会双注册(直接
  赋值别名 `X = 主类` 会进 `dir()`,同一类被注册两次、roster 双行,禁用)。
- 行为对照走执行面,不止读码面:定稿前把 1-2 个同 archetype 兄弟源**跑起来**——
  用 pytest 解释器现场调它的行解析/Evidence 构造面(喂一行真实样本,打印产出的
  记录全 dict);键路由语义(CIDR 行成员查询:含属命中/部分前缀不命中/一行多证据
  并存)用它的 query() 实测对照。你的记录面照**运行时观测到的形状**落——字段集、
  缺值省略面、计数类型、列表组法——不照从代码想象出来的形状。
- 生命周期硬契约:`download()` 只取数据不碰存储;`rebuild()` 是唯一写路径
  (rebuild_lmdb+on_commit=self._set_reader4 原样抄,#646 起一对值一次交出);`load()` 纯 mmap;
  `query(ip)` 读 env。ApiSource 基类已删(PR #13,逐 IP 计费红线)——不存在,别找。
- **数据文件落位(#479 硬规定,同 GATE 门直连)**:源类 `filename` 类属性声明的文件名
  就是审计面真源——实抓的完整数据文件存沙箱 `backend/data/<filename>`;`_path`
  由基类按 filename 派生(data_dir / filename),不要自己重定义路径。缺这份文件,
  GATE 第三道同起点审计直接红(no raw file / not audited)。
- 元数据在源文件内声明(类属性):`category` / `reliability` / `authoritative_for`
  ——注册表与融合表从这些属性派生,不手编 _registry/_merge 的表。**取值惯例:沙箱内
  同 category 兄弟源的 declared 取值就是惯例真源**——写 2-3 个同 category 源的
  reliability/classification_type 对齐着抄(tests/source_infra 会断言 declared 元数据
  达仓内下限,自造低值=门红)。
- 分类受控词表:映射落 `backend/ipdb/_classification.py` 的 per-source `_MAP`,
  受 `normalize()` 约束;不在词表里的类型先查 `ALL_KNOWN` 再措辞,不造新词。
- **分类码/类型码映射全表律(跨源断言族)**:数据带不透明类型码/分类值列
  (数字码、缩写标签、专有分类名)时,映射的**真源 = 出版方官方码表**——码表页/
  数据集文档与数据文件同律实抓通读(`run_bash`),**禁止凭直觉发明码义**;官方
  码表里查不到的码,在 `_MAP` 头注如实记「未文档化」。映射表必须**逐值全覆盖**:
  实抓全量里该列出现过的每一个取值都要点算——要么映射条目、要么显式落 other;
  表外值运行时走 `normalize()` 的 other 兜底(沙箱 `_classification.py` 的
  `normalize()` 文档与兄弟 `_MAP` 头注就是惯例面,照抄它们的形状)。**原值存活**:
  落 other/回退时原生值必须在记录面可查(槽位照兄弟源同面惯例);同键多值/多码
  的分组语义(一 key 多值→按 canonical 分组 N 条,还是收集成列表槽)也照兄弟源
  惯例。逐源测试每形态至少断言一条:表内值落词表键、表外值落 other 且原值可查、
  多值键分组形状。
- 字段路由按 `_evidence.py` 三层槽位(CORE_FIELDS/SCALAR_SLOTS/RICH_SLOTS)逐字段
  落定,交接单 `field_routing` 只是草案,冲突以槽位规则为准。**逐列落位:样张每一列
  都要找到兄弟源同名列的既有映射照抄**(如 AS 名称列→as_name、国家码列→country
  类既有惯例),拿不准的列查槽位定义,**不默认塞 extra**。计数/次数类列
  (hits/reports/出现次数)同样查槽位与兄弟源同列惯例落位。
- **坏行/坏值处置惯例(跨源断言族)**:行级坏→整行丢弃,rebuild 键计数不含;
  字段级坏(数值/计数列不可解析)→**该键省略**——省略与置 0、置 None 在契约上是
  三个形状,不可互换。**行丢弃仅限键列坏**(键列=IP/CIDR 等定位列缺席或全行
  不可解析):值列/可路由列坏一律走键省略,不升级行丢弃;列数异常(短行/尾部
  空列/多余列)只要键列可解析就不判坏行,按缺列落键省略面。部分信息残行
  (如有 IP 缺前缀长)按兄弟源同面惯例处置,无惯例可照则丢弃。你的测试必须含
  脏行夹具(实抓全量里逐字选的脏行)并断言处置面:脏行不进键计数、坏值键不在
  记录面、噪声行不污染任何键。

## 工具纪律

- `write_file` 只写沙箱内文件;`run_bash` 沙箱根内执行;`run_pytest` 跑测试。
- 跑测试一律用 `run_pytest` 工具:`run_bash` 里跑 pytest 不入转录机检面,G_IMPLEMENT
  的首红末绿回算只认 `run_pytest` 种子序。
- 测试只许用真实样张与公开网络面取的数据,不手编「应该出现的」结果。
- **收尾自检**:终答前用 `run_pytest` 跑 `backend/tests/source_infra/ -q
  --ignore=tests/source_infra/test_feeds_manifest_sync.py` 与你自己的测试文件,两类全绿才算完
  ——GATE 门就是这套组合,提前自检(这些是沙箱内公共门,不是答案)。不要去掉这个
  `--ignore`:探测清单 `ops/pipeline-core/feeds.txt` 的登记↔清单同步检查对一个刚加的源必然
  红,而清单行不由你写(多端点源要人选代表)——那是提交前由脚本补的一步(#456)。
  **不要改 `ops/pipeline-core/feeds.txt`,也不要改那份测试里的豁免表。**

## 终答契约

实现转绿后,终答单条 JSON(不要围栏、不要散文):

```json
{"name": "<stem>(逐字=钉死的 stem;勿填交接单人类可读名)", "test_file": "backend/tests/sources/test_<stem>.py", "source_file": "backend/ipdb/_sources/<stem>.py", "red_observed": true, "green_observed": true, "notes": "一句话:红的原因/绿的依据/残留"}
```

- `test_file`/`source_file` 相对沙箱根;门会验文件真在场与 stem 一致。
- `red_observed`/`green_observed` 只在亲眼见过对应 pytest 输出后置 true——
  转录机检(首红末绿)独立回算,谎报必被门抓。
