# `_strkeys/` — 证据索引(标准键库)

## 职责

每个带键源一个小库(`.strkeys.lmdb`),存「域名 / URL / 文件哈希 → 证据行」的标准键索引:写(排序落库)、读(逐键取证据)、反查(`read_keys_rev` / negidx 边车)、格式代(`KEYS_FORMAT_REV`)。格式或分型规则一动就是证据索引格式改动,必须同时升 `KEYS_FORMAT_REV`(见 `doc/GLOSSARY.md` 的「证据索引」「查询对象」词条)。

## 入口

- 包本体:`__init__.py`(原平铺 `_strkeys.py` 整体搬入,查询链 `from ipdb import _strkeys` 不变;反查 `read_keys_rev` 在此,纪元指针存取归顶层 `_revindex` 模块)。
- 卫星:`_strkeys_negidx.py`(负索引边车——「库里有哪些键」的排序数组,`IP_RADAR_KEY_NEGIDX` 开关);包外一律 `from ipdb._strkeys import _strkeys_negidx`。
- CLI:`python -m ipdb._strkeys`(等于原 `python -m ipdb._strkeys_negidx`,见 `__main__.py`)。

## 改前先读

- 本包两条哲学红线:证据永不灭失(动写路径先想存量库怎么回算)、变起来不塌(epoch/ptr 语义,见 `doc/GLOSSARY.md`)。
- 改格式先跑等价门:`scripts/bench_equiv.py`(dump/compare,固定 `--asof` 秒)。
- 开关判据只在 `_strkeys_negidx.enabled()` 一处,别在调用方复制开关字面量。

## 不要放

- 与标准键库无关的检索/评分逻辑(去 `ipdb` 平铺层或各自子包)。
- 新的数据源接入(源登记走 `_registry` / `_sources`)。
- 依赖本包私有名的 hack:组合根(生产代码)只用 `__all__` 里列的名字,其余均为内部实现;tests 与 scripts 照旧直连。
