# `_stix_model/`

STIX 2.1 导出的单一真源包(#2388 波 1,由平铺三件 `ipdb/_stix_model.py` / `_stix_build.py` / `_stix_export.py` 原样搬入;行为零变化,字节级门把着)。

## 地图

- `__init__.py` — 核心模型:`publisher_objects`(发布者对象)、快切再导出 `bundle_for` / `publisher_indicates`(来自 `_stix_build`)与 `to_stix_bundle` / `to_stix_bundle_for_key` / `append_related_objects`(来自 `_stix_export`)。
- `_stix_build.py` — 新版 bundle 端点(`GET /api/stix/bundle`)的装配:`bundle_for`、`publisher_indicates`、对象工厂(`scalar_objects` / `fused_indicator` 等)。
- `_stix_export.py` — 结果导出端点的装配:`to_stix_bundle`、`to_stix_bundle_for_key`、`append_related_objects`(关系追加)。

## 改它先读

- 组判定词门:两组出口同口径 —— 只看组 verdict 是否属于指控类(`_types._ACCUSING`),见 `_stix_export.to_stix_bundle_for_key` 的 Indicator 门注释(#1667 方案件 Q4 裁)。
- 哈希不打分、不带 confidence:见 `_stix_export` 的「哈希行」注释(#1041)。
- 确定性 id(不用墙上钟):所有 SDO 时间取 `asof` 锚,id 用 uuid5 项目命名空间种子 —— 改种子会改全部导出 id,先过字节级门(`scripts/stix_attrib_bytecheck.py`、`dev/2221-T41-ocrfix/bytecheck.py`)。
- 分组规则单一真源在 `ipdb/_merge.py` 的 `group_observations`(#1041);本包不复刻分组逻辑。

## 不要放

- 非 STIX 出口的东西(合并/打分逻辑放 `_merge`,声明与打分口径放 `_declarations.py` 一线)。
- 平铺模块(`ipdb/_xxx.py`)回搬;新文件先进本包,再议。
