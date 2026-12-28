#!/usr/bin/env python3
r"""check_copy_sync.py — 文案多落点同步门(correct 技能类 2,层② CI 门)。

问题形态(i18n_literal_keys.test.ts 只兜「键缺失」,兜不住另一形态):
同一句文案在 locale、contrast_scan.py 自检等待串、测试断言、MANUAL 手册转述
多处各写一份,改一处漏多处。近 7 天发作:PR #1249 / 7971ee34e(#1246 关系段
空态文案统一后 contrast 等待串没同步,单独一刀修;手册第三处 MANUAL:130 并入
#1250)、#1247 P2-3(closeRecovered 确认句范围说得比实现大)、d978e4bec(#991
truncatedLines 插值参数漏 ?? 0)、65f3a5097(#1175 P2,400 文案改通用说法后
docstring/测试措辞再对齐)。

机制:本脚本维护一份「同一句文案的多个落点」名单(ROSTER)。每条 =
规范落点(zh-CN.json 的 key,或后端代码里的字面量)+ 镜像落点列表,镜像按
策略核:
- same-key       镜像 locale(en.json)必须有同名 key(措辞允许意译,只核键在);
- canonical-text 镜像文件必须出现「现规范文案」本体(from: zh 缺省 / en)——
                 contrast 自检等待串这一类:文案改了它没跟,等于等待旧文案,
                 首轮 CI 红(#1249 首轮即此处漏);
- canonical-each 镜像文件必须同时出现 zh 与 en 现文案(测试断言常写 zh|en
                 双语正则,两个语种的现文案都得在文本集合里);en 键缺失即红,
                 不静默当空串(review-1254 P2-1);
- literal        「互相点名」落点:名单登记一个短语,先对账——该短语必须仍是
                 规范现文案(.from 语种,缺省 zh)的子串,规范文案把它删了即红
                 (review-1254 P1:原实现只查名单写死的串,规范文案删掉点名
                 短语后镜像成了空 check);再查短语仍在镜像文件里;
- keyphrase      规范文本前 N 字出现在镜像文件(MANUAL 转述句不逐字);
                 review-1254 P2-2:N 缺省时 ≤16 字取全文(「未查询到关联数据」
                 正好 8 字,截前 8 字对它没有余量),更长才截 8;
- usage-shape    镜像文件里凡含 anchor 的行都必须命中 must_match 正则
                 (truncatedLines 判例:插值处必须带 ?? 0 缺省,d978e4bec);
                 min_hits 设最少命中数(T3:contrast 等待串两处只改一处时
                 命中数不足,#1249 原样)。

名单初版登记近 7 天出过事的组(见各条 why 注释)。名单靠手工登记,新文案
多落点没登记就漏——门只保已知的;文案整组一起改 = 各处同步更新,门照绿。
「文案是否过期/范围是否说大了」(#1247 P2-2)是判断题,归文档层,不机械化。

已知限制(review-1254 P2-5,现在七组都不触):文本策略是纯子串,文案里若出现
正则元字符,测试文件里会写成 `\.` 或插值形态,子串对不上会误红——比对时把
两侧的反斜杠剥掉再对一次兜常见形态;usage-shape 的 anchor 绑死变量名
`truncated`,改名要连名单一起改。

已知限制(correct 第二刀 T3 补记,两条都是「门不管」而不是「门会拦」):
1. 名单靠手工登记(ROSTER),没登记的文案组这道门一概不核;
2. contrast_scan.py 里还有五处没登记的写死中文等待串(标题「关系」两处、
   「立即更新」「演示模式」「确定清除」各一处),本票不动,登记与否待后续票。

跑法(仓根或 backend/,与 check_source_counts.py 同风格):
  python scripts/check_copy_sync.py   # 退出码 0=绿;1=红,逐条 file:line + 修法
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
ZH_LOCALE = "frontend/src/i18n/locales/zh-CN.json"
EN_LOCALE = "frontend/src/i18n/locales/en.json"
# Second Edge CC BY 4.0 署名串(上游 intel 页逐字;#1433 许可合规文案,#1007
# 红线同款 literal 防漂:规范侧 literal == text 整句受保护)。
SECOND_EDGE_ATTRIBUTION = ("Threat data from Second Edge (https://www.second-edge.com/intel.html), licensed under CC BY 4.0")

# #1007 红线成文句(B.1 原文,所有者 2026-12-18 定稿):单一拼写源,
# 名单条与测试夹具都引用这里,不许各自手抄。
ZH_REDLINE = ("IP Radar 不向任何线上服务要情报,也不把你要查的东西交给第三方。"
              "唯一的外发是本实例自己部署的递归解析器发出的域名查询:每天一轮,"
              "只查情报源列出的域名和 URL 的主机。每条解析记录都带着查询时间、"
              "回答的解析器和答案;原始记录原样保留,随时可以回算。")
# #1578 cron 车道轮失败告警的手册句(中英各一;ROSTER 两条与 test_check_copy_sync
# 的最小夹具同源单拼写,不许各自手抄)。
ZH_CRON_FAIL_ALERT = ("按轮号去重——补一行 `round_failed` 台账并经 apprise 外发一次告警")
EN_CRON_FAIL_ALERT = ("deduplicates by round id — appends one `round_failed` ledger row and sends a")

# #1626 容器日志读法的手册句(中英各一;ROSTER 两条与 #1578 cron-fail 同型)。
# #1864 物化内存预算句(中英手册各一;README 双语各有转述,#1578 同型双人组
# + README keyphrase 镜像)。句子改了连 literal 与两条 README 镜像一起改。
ZH_MEM_BUDGET = ("每个源物化时有内存预算 **500 MB**(由离线物化脚本 `scripts/materialize_source.sh` 执行;峰值超线的离线构建不生效,少数源在限额表里各有自己的上限、超自己的上限才拒")
EN_MEM_BUDGET = ("materialization memory budget of **500 MB** applied by the offline materialization script (`scripts/materialize_source.sh`; offline builds over the line are rejected; a few sources each carry a higher limit of their own in the limit table — rejected only past their own limit")
# 与 README 逐字一致(#1868 P2-7:keyphrase 只查规范句前 8 字,查不到这
# 个常量,它必须自己跟 README 同步)。
ZH_MEM_BUDGET_README = ("每个源物化时有内存预算 500 MB，峰值超 500 MB 的离线构建不生效；少数老源本来就超过 500 MB，它们各有一条更高的上限，只超自己的上限才拒")
EN_MEM_BUDGET_README = ("every source has a 500 MB materialization memory budget; offline builds whose peak exceeds it are rejected; a few long-standing sources are already over 500 MB and each carries a higher limit of its own — rejected only past that limit")

ZH_LOG_HEALTH = ("compose 健康轮每 30 秒从容器内 127.0.0.1 打的 `GET /api/db-status` 不产生 access log 行（4xx/5xx 仍保留）")
EN_LOG_HEALTH = ("those hits do not produce access-log lines (4xx/5xx are still kept)")

# #2116:db-status「新库加载失败,仍在用上一纪元」告警句。后端常量
# backend/ipdb/_registry.py 的 RELOAD_FAILED_WARN_PREFIX 是唯一规范落点,
# 测试断言与中文手册逐字跟它;英文手册单独一条。
ZH_RELOAD_FAILED = ("新库加载失败,仍在用上一纪元")
EN_RELOAD_FAILED = ("Reload failed, still serving the previous epoch")

# #1651 加源流程 data_license 强制核对步的手册句(中英各一;#1578 同型双人组)。
ZH_LICENSE_GATE = ("加源流程含强制的 data_license 核对步:上游许可原文核不到就缺省不收,仅所有者例外放行时才写 `unknown` 并开补证票")
EN_LICENSE_GATE = ("The add-source flow includes a mandatory data_license check: if the upstream license text cannot be verified, "
                   "the source is rejected by default, and only under an owner exception is the value `unknown` plus a follow-up evidence ticket")
# #1917 声明文件后缀句:手册双语各一句(五步第①条尾,同句多址防漂)。
ZH_DECL_SUFFIX = ("文件必须用 `.yaml` 或 `.yml` 后缀(两种都认,大小写不敏感);其它后缀的文件扫描时跳过并打一行 WARN")
EN_DECL_SUFFIX = ("the file must use a `.yaml` or `.yml` suffix (both accepted, case-insensitive); "
                  "files with any other suffix are skipped with a WARN line at scan time")

# #1651 r2:sgitf_ai_agents #1457 ③ 裁决口径句(#1808 回修 P1-2 起手册署名段
# 改按许可判行、名单删除,#1457 ③ 裁决句只剩源表行落点,中英两人组;
# zh 源表行用全角标点)。
ZH_SGITF_ROW = ("许可原文未取得，所有者裁直接收录、不发邮件不下线（#1457 ③），无在途确认，值仅作状态标记")
EN_SGITF_ROW = ("license text not obtained, owner ruled direct admission with no email / no takedown "
                "(#1457 ③), no confirmation in flight, value is a status marker only; domain rows only")
# #1808 回修:署名段不再带裁决句 → 段落钉条改指源表行同串(见各登记条 why)。
ZH_SGITF_ATTR = ZH_SGITF_ROW
EN_SGITF_ATTR = EN_SGITF_ROW

# #1859 票 D:手册「暂不支持」句(review-1901 发现中英两句不一致——英文句
# 里有「Keyed sources」,键行词汇落地后这句必须去掉,两边都改成同样四项)。
ZH_MANUAL_NOT_SUPPORTED = ("**暂不支持。**带密钥的源、读本机文件的源、条目数比上次掉一半就拒绝生效、文件夹自动监听。")
EN_MANUAL_NOT_SUPPORTED = ("**Not yet supported.** Sources that need an API key, sources read from local files, "
                           "rejecting a source whose entry count dropped by half since last time, directory auto-watching.")

# #1626 热修:容器日志时间戳读法的手册句(中英各一;json-file 无时间戳
# log-opt,生产被 `unknown log opt 'timestamps'` 拒后改写为 docker logs
# --timestamps + 行内 asctime 口径)。
ZH_LOG_TS = ("每行日志带应用级 UTC 时间戳（行内 asctime，对时以它为准）")
EN_LOG_TS = ("every log line carries an application-level UTC timestamp "
             "(in-line asctime; trust it for clock correlation)")

EN_REDLINE = ("IP Radar never fetches intelligence from online services and "
              "never hands your queries to a third party. The only outbound "
              "traffic is DNS: the recursive resolver bundled with this "
              "instance looks up, once a day, the domain names and URL hosts "
              "listed by your intel sources. Every resolution record carries "
              "the time it was observed, the resolver that answered, and the "
              "answer itself; the raw records are kept unchanged and can be "
              "replayed.")

POLICIES = ("same-key", "canonical-text", "canonical-each", "literal",
            "keyphrase", "usage-shape")

# 名单:每条 id 唯一、why 必须带 PR 号(卫生:防「待查」混入,同
# check_source_counts 的例外须带原因)。
ROSTER: list[dict[str, Any]] = [
    # #1864 物化内存预算句:手册双语各一句 + README 双语转述(keyphrase)。
    {
        "id": "mem-budget-sentence-zh",
        "why": "#1864:每源物化 500 MB 预算的手册句(zh 落点;README zh 转述进镜像)",
        "canonical": {"path": "doc/MANUAL.zh-CN.md",
                      "literal": ZH_MEM_BUDGET, "text": ZH_MEM_BUDGET},
        "mirrors": [{"path": "README.zh-CN.md", "policy": "keyphrase",
                     "text": ZH_MEM_BUDGET_README}],
    },
    {
        "id": "mem-budget-sentence-en",
        "why": "#1864:每源物化 500 MB 预算的手册句(en 落点;与 zh 条一起改,README en 转述进镜像)",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": EN_MEM_BUDGET, "text": EN_MEM_BUDGET},
        "mirrors": [{"path": "README.md", "policy": "keyphrase",
                     "text": EN_MEM_BUDGET_README}],
    },
    # #1578 runbook 句:cron 车道轮失败出声点(中英手册各一句,同句多址防漂;
    # 规范侧非 locale 键,走 csv-400/redline 的 literal 双人组同型)。
    {
        "id": "cron-fail-alert-runbook-zh",
        "why": "#1590:cron 车道轮失败告警的手册句(zh 落点;跨语言对拆两条,ops-card-readme 同型)",
        "canonical": {"path": "doc/MANUAL.zh-CN.md",
                      "literal": ZH_CRON_FAIL_ALERT, "text": ZH_CRON_FAIL_ALERT},
        "mirrors": [],
    },
    {
        "id": "cron-fail-alert-runbook-en",
        "why": "#1590:cron 车道轮失败告警的手册句(en 落点;与 zh 条一起改)",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": EN_CRON_FAIL_ALERT, "text": EN_CRON_FAIL_ALERT},
        "mirrors": [],
    },
    # #1651 加源流程 data_license 核对步的手册句(中英各一,同 #1578 双人组)。
    {
        "id": "license-gate-manual-zh",
        "why": "#1651:加源流程 data_license 核对步手册句(zh 落点;与 en 条一起改)",
        "canonical": {"path": "doc/MANUAL.zh-CN.md",
                      "literal": ZH_LICENSE_GATE, "text": ZH_LICENSE_GATE},
        "mirrors": [],
    },
    {
        "id": "license-gate-manual-en",
        "why": "#1651:加源流程 data_license 核对步手册句(en 落点;与 zh 条一起改)",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": EN_LICENSE_GATE, "text": EN_LICENSE_GATE},
        "mirrors": [],
    },
    # #1917 声明文件后缀句(中英各一,同 #1578 双人组)。
    {
        "id": "decl-suffix-manual-zh",
        "why": "#1917:声明文件 .yaml/.yml 后缀手册句(zh 落点;与 en 条一起改)",
        "canonical": {"path": "doc/MANUAL.zh-CN.md",
                      "literal": ZH_DECL_SUFFIX, "text": ZH_DECL_SUFFIX},
        "mirrors": [],
    },
    {
        "id": "decl-suffix-manual-en",
        "why": "#1917:声明文件 .yaml/.yml 后缀手册句(en 落点;与 zh 条一起改)",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": EN_DECL_SUFFIX, "text": EN_DECL_SUFFIX},
        "mirrors": [],
    },
    # #1651 r2:sgitf_ai_agents #1457 ③ 裁决口径句(手册署名段 + 源表行,中英四人组)。
    {
        "id": "sgitf-attribution-manual-zh",
        "why": "#1651 r2:sgitf 源表行许可口径句 zh 别名落点(#1808 回修后署名段不再带裁决句)",
        "canonical": {"path": "doc/MANUAL.zh-CN.md",
                      "literal": ZH_SGITF_ATTR, "text": ZH_SGITF_ATTR},
        "mirrors": [],
    },
    {
        "id": "sgitf-attribution-manual-en",
        "why": "#1651 r2:sgitf 源表行许可口径句 en 别名落点(#1808 回修后署名段不再带裁决句)",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": EN_SGITF_ATTR, "text": EN_SGITF_ATTR},
        "mirrors": [],
    },
    {
        "id": "sgitf-row-zh",
        "why": "#1651 r2:sgitf 源表行许可口径(zh 落点;与 en 条一起改)",
        "canonical": {"path": "doc/MANUAL.zh-CN.md",
                      "literal": ZH_SGITF_ROW, "text": ZH_SGITF_ROW},
        "mirrors": [],
    },
    {
        "id": "sgitf-row-en",
        "why": "#1651 r2:sgitf 源表行许可口径(en 落点;与 zh 条一起改)",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": EN_SGITF_ROW, "text": EN_SGITF_ROW},
        "mirrors": [],
    },
    # #1859 票 D:手册「暂不支持」句中英各一(review-1901:英文句多
    # 「Keyed sources」一项,词汇落地后两边改齐)。
    {
        "id": "manual-not-supported-zh",
        "why": "#1859:手册「暂不支持」句(zh 落点;与 en 条一起改,review-1901 P2 记的不一致已在票 D 改齐)",
        "canonical": {"path": "doc/MANUAL.zh-CN.md",
                      "literal": ZH_MANUAL_NOT_SUPPORTED, "text": ZH_MANUAL_NOT_SUPPORTED},
        "mirrors": [],
    },
    {
        "id": "manual-not-supported-en",
        "why": "#1859:手册「Not yet supported」句(en 落点;与 zh 条一起改,去掉 Keyed sources 换成 API key 口径)",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": EN_MANUAL_NOT_SUPPORTED, "text": EN_MANUAL_NOT_SUPPORTED},
        "mirrors": [],
    },
    # #1626 容器日志加时间戳 + 健康轮降噪的手册句(中英各一,同 #1578 双人组)。
    {
        "id": "log-health-noise-runbook-zh",
        "why": "#1626:容器日志读法手册句(zh 落点;与 en 条一起改)",
        "canonical": {"path": "doc/MANUAL.zh-CN.md",
                      "literal": ZH_LOG_HEALTH, "text": ZH_LOG_HEALTH},
        "mirrors": [],
    },
    {
        "id": "log-health-noise-runbook-en",
        "why": "#1626:容器日志读法手册句(en 落点;与 zh 条一起改)",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": EN_LOG_HEALTH, "text": EN_LOG_HEALTH},
        "mirrors": [],
    },
    # #1626 热修:时间戳读法句(同上双人组;替换掉 825c18696 写错的
    # timestamps log-opt 口径,防两本手册再漂)。
    {
        "id": "log-timestamps-runbook-zh",
        "why": "#1626 热修:容器日志时间戳读法手册句(zh 落点;与 en 条一起改)",
        "canonical": {"path": "doc/MANUAL.zh-CN.md",
                      "literal": ZH_LOG_TS, "text": ZH_LOG_TS},
        "mirrors": [],
    },
    {
        "id": "log-timestamps-runbook-en",
        "why": "#1626 热修:容器日志时间戳读法手册句(en 落点;与 zh 条一起改)",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": EN_LOG_TS, "text": EN_LOG_TS},
        "mirrors": [],
    },
    # #2116:重建后新库加载失败的照实报句(双人组:zh 带测试与手册镜像,
    # en 手册单独一条;后端常量是唯一规范落点)。
    {
        "id": "reload-failed-warn-prefix",
        "why": "#2116:db-status 新告警句的中文前缀;后端字面量是唯一规范落点,测试与中文手册跟着改",
        "canonical": {"path": "backend/ipdb/_registry.py",
                      "literal": ZH_RELOAD_FAILED, "text": ZH_RELOAD_FAILED},
        "mirrors": [
            {"path": "backend/tests/core/test_reload_failed_status.py", "policy": "literal",
             "text": ZH_RELOAD_FAILED,
             "fix": "测试断言里的前缀必须逐字等于后端常量"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "keyphrase",
             "fix": "手册句必须逐字含前缀「新库加载失败,仍在用上一纪元」"},
        ],
    },
    {
        "id": "reload-failed-warn-manual-en",
        "why": "#2116:英文手册里同一句(与 zh 条一起改)",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": EN_RELOAD_FAILED, "text": EN_RELOAD_FAILED},
        "mirrors": [],
    },
    # 关系段空态句:#1246(5ec1ad137)把 0 结果空态统一为「未查询到关联数据」,
    # contrast 自检等待串漏同步,7971ee34e(#1249)单独一刀修;手册转述第三处
    # (doc/MANUAL*.md:130)同样漏,review-report-1249.md:29 P2-2 点名,已补齐。
    {
        "id": "relations-none-point-here",
        "why": "#1246/#1249:空态文案统一后 contrast 等待串与手册转述各漏一刀",
        "canonical": {"path": ZH_LOCALE, "key": "result.relations.status.nonePointHere"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key",
             "key": "result.relations.status.nonePointHere"},
            {"path": "scripts/contrast_scan.py", "policy": "usage-shape",
             "anchor": 'TEXT["result.relations.status.nonePointHere"]',
             "must_match": r"wait_for_text\(TEXT\[\"result\.relations\.status\.nonePointHere\"\]",
             "min_hits": 2,
             "fix": "contrast_scan.py 两处关系空态等待串都必须走 TEXT[\"result.relations.status.nonePointHere\"](#1249 原样:两处只改一处 → 命中数不足 min_hits,红;全写死 → 零命中,红)"},
            {"path": "frontend/src/components/__tests__/RelationsSection.test.tsx",
             "policy": "canonical-each",
             "fix": "RelationsSection.test.tsx 空态断言文本集合须仍出现两个语种的现文案"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "keyphrase",
             "fix": "手册转述句需改用现空态文案的关键短语(≤16 字取全文)"},
            {"path": "doc/MANUAL.md", "policy": "canonical-text", "from": "en",
             "fix": "英文手册转述句需引用现空态文案"},
        ],
    },
    # 关系段段底声明:#1246 定稿句(段底声明书面化),en 同 key 与段组件注释同改;
    # 段底声明改写过一次(#1246),登记防再漂。
    {
        "id": "relations-note",
        "why": "#1246:段底声明定稿句,防再漂",
        "canonical": {"path": ZH_LOCALE, "key": "result.relations.note"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "result.relations.note"},
            {"path": "frontend/src/components/RelationsSection.tsx", "policy": "literal",
             "text": "不构成恶意结论",
             "fix": " RelationsSection.tsx 段底声明注释(#1246 定稿)须与现文案一致;声明改写时注释同改"},
        ],
    },
    # 「解析器未配置」:同在 MANUAL:130 一句里,contrast 自检与测试断言也各有
    # 一份(review-1254 P2-7 顺手登记)。
    {
        "id": "relations-resolver-off",
        "why": "#1246/#1249 P2-7:解析器未配置同句多址,与空态句同段登记",
        "canonical": {"path": ZH_LOCALE, "key": "result.relations.status.off"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "result.relations.status.off"},
            {"path": "scripts/contrast_scan.py", "policy": "usage-shape",
             "anchor": 'TEXT["result.relations.status.off"]',
             "must_match": r"wait_for_text\(TEXT\[\"result\.relations\.status\.off\"\]",
             "min_hits": 2,
             "fix": "contrast_scan.py 两处关系 off 等待串都必须走 TEXT[\"result.relations.status.off\"](#1249 同型:只改一处或全写死都红)"},
            {"path": "frontend/src/components/__tests__/RelationsSection.test.tsx",
             "policy": "canonical-text", "from": "en",
             "fix": "RelationsSection.test.tsx 的 resolver-off 断言须仍匹配现文案"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "canonical-text", "from": "zh",
             "fix": "手册转述句需引用现状态文案"},
            {"path": "doc/MANUAL.md", "policy": "canonical-text", "from": "en",
             "fix": "英文手册转述句需引用现状态文案"},
        ],
    },
    # ops.pending.digestEmptyHint 与「一键关已恢复项」按钮互相点名:#1247 P2-2
    # digest 提示与新按钮打架;P2-3 确认句「关掉所有 active 条目」范围说大(后端
    # 实际只关 download_failure / staleness 两族)。T3(correct 第二刀):按钮点名
    # 从 literal 镜像(假镜像:canonical 与镜像同文件同串,永远走不到红分支,
    # review-1254-fix P2-C)改成组级显式字段 canon_requires。
    {
        "id": "ops-digest-close-recovered",
        "why": "#1247 P2-2/P2-3:digest 提示与 close 按钮互指、确认句范围说大",
        "canonical": {"path": ZH_LOCALE, "key": "ops.pending.digestEmptyHint"},
        # 显式字段:规范现文案必须仍点名按钮字面;删掉 = 镜像侧成空 check,红
        # 并点名规范文件(原 literal 镜像的规范侧对账逻辑,提出来专管这一条)。
        "canon_requires": "一键关已恢复项",
        "canon_requires_fix": "digestEmptyHint 仍须点名按钮字面(与 ops.pending.closeRecovered.button 一致);删掉点名即红(review-1254 P1)",
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "ops.pending.digestEmptyHint"},
            {"path": EN_LOCALE, "policy": "same-key",
             "key": "ops.pending.closeRecovered.button"},
            {"path": "frontend/src/pages/__tests__/OpsPendingSection.test.tsx",
             "policy": "canonical-each", "zh_key": "ops.pending.closeRecovered.button",
             "en_key": "ops.pending.closeRecovered.button",
             "fix": "OpsPendingSection.test.tsx 文本集合里须出现两个语种的现按钮文案"},
        ],
    },
    # closeRecovered 后果句:#1247 P2-3 的当面。测试断言只钉英文片段
    # (/only closes the tickets/ 与 /does NOT disable sources/ 都在后果句 en
    # 文案里,OpsPendingSection.test.tsx:174-175;review-1254 P2-7 顺手登记);
    # literal 短语先对账「仍是 en 现文案子串」。确认句(confirm)不登记:test
    # 断言没有它的片段;措辞(#1247 P2-3「范围说大」)已由所有者裁决
    # (correct 第二刀 T2 附加件,2026-12-17 grill Q6):en 确认句改为
    # "This closes the active download_failure / staleness items whose source
    # has recovered …",机械门不拦判断题(#1247 正文)。
    {
        "id": "ops-close-consequence",
        "why": "#1247 P2-3:后果句(只关单不碰源)与测试断言片段同步",
        "canonical": {"path": ZH_LOCALE, "key": "ops.pending.closeRecovered.consequence"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key",
             "key": "ops.pending.closeRecovered.consequence"},
            {"path": "frontend/src/pages/__tests__/OpsPendingSection.test.tsx",
             "policy": "literal", "from": "en", "text": "only closes the tickets",
             "fix": "OpsPendingSection.test.tsx 后果句断言片段须仍是现 en 文案的子串"},
            {"path": "frontend/src/pages/__tests__/OpsPendingSection.test.tsx",
             "policy": "literal", "from": "en", "text": "does NOT disable sources",
             "fix": "OpsPendingSection.test.tsx 后果句断言片段须仍是现 en 文案的子串"},
        ],
    },
    # 卡片标题中性化(#1487,2026-12-19 所有者裁:一轮探测失败就出卡,旧标题
    # 「连续失败」名不副实):标题键中英两份 + 两个前端测试文件的断言同步。
    {
        "id": "ops-card-ask-title",
        "why": "#1487:卡片标题改「等你裁决」后中英 locale 与前端测试断言同步",
        "canonical": {"path": ZH_LOCALE, "key": "ops.pending.ask"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "ops.pending.ask"},
            {"path": "frontend/src/pages/__tests__/OpsPendingSection.test.tsx",
             "policy": "literal", "from": "en", "text": "needs your ruling",
             "fix": "OpsPendingSection.test.tsx 须仍用新标题英文现文案断言(#1487)"},
            {"path": "frontend/src/pages/__tests__/OpsPage.test.tsx",
             "policy": "literal", "from": "en", "text": "needs your ruling",
             "fix": "OpsPage.test.tsx 须仍用新标题英文现文案断言(#1487)"},
        ],
    },
    # README 健康轮分句(#1487):「连续失败的源会进待处理」与实际行为不符,
    # 改「体检发现问题的源…」;中英两句登记防漂。
    # 中英各一条独立登记(keyed-roster-sentence-zh/en 先例:非 locale 文件的
    # 跨语言对没法用 literal 镜像的 from 语义,拆两条各空 mirrors)。
    {
        "id": "ops-card-readme-pending-zh",
        "why": "#1487:README 健康轮分句改「体检发现问题」后 zh 落点登记防漂",
        "canonical": {"path": "README.zh-CN.md",
                      "literal": "体检发现问题的源会进管理台「待处理」",
                      "text": "体检发现问题的源会进管理台「待处理」"},
        "mirrors": [],
    },
    {
        "id": "ops-card-readme-pending-en",
        "why": "#1487:README 健康轮分句改「体检发现问题」后 en 落点登记防漂(与 zh 条一起改)",
        "canonical": {"path": "README.md",
                      "literal": "sources with a problem found by the check land in",
                      "text": "sources with a problem found by the check land in"},
        "mirrors": [],
    },
    # 月报「域名 / 网址 / 文件哈希的证据」节标题(#1475,#1030 命名裁决落地):
    # 同一标题在 monthly.py(生成)、test_eval_keyed_monthly.py(落位断言)、
    # monthly_eval.sh(注释点名)三处各写一份,改一处漏多处 → 登记防漂。
    {
        "id": "monthly-keyed-evidence-heading",
        "why": "#1475:月报节标题改词后三处各写一份,登记防漂",
        "canonical": {"path": "backend/ipdb/_eval/monthly.py",
                      "literal": "## 域名 / 网址 / 文件哈希的证据",
                      "text": "## 域名 / 网址 / 文件哈希的证据"},
        "mirrors": [
            {"path": "backend/tests/eval/test_eval_keyed_monthly.py", "policy": "literal",
             "text": "## 域名 / 网址 / 文件哈希的证据",
             "fix": "test_eval_keyed_monthly.py 的节标题落位断言须引用现标题(旧词「键证据」已退役,见 GLOSSARY 改名对照)"},
            {"path": "scripts/monthly_eval.sh", "policy": "literal",
             "text": "域名 / 网址 / 文件哈希的证据",
             "fix": "monthly_eval.sh 注释点名的节标题须与新标题一致"},
        ],
    },
    # #2017(review-2037 P3-1):月轮壳开头拼出来的 face: 行格式,手册
    # deploy/ops-cron.md 写死了同一句(月轮后验收对着 journal 比的字符串);
    # 壳里是拼接不是字面量,登记针用拼接公共段防两边各漂。
    {
        "id": "monthly-face-line-format",
        "why": "#2017:月轮壳 face: 行格式与手册期望行,登记防漂(review-2037 P3-1)",
        "canonical": {"path": "scripts/monthly_eval.sh",
                      "literal": "(主腿; IP_RADAR_EVAL_PARSER_FACE=",
                      "text": "(主腿; IP_RADAR_EVAL_PARSER_FACE="},
        "mirrors": [
            {"path": "deploy/ops-cron.md", "policy": "literal",
             "text": "(主腿; IP_RADAR_EVAL_PARSER_FACE=",
             "fix": "deploy/ops-cron.md 的 face: 行期望示例须与 monthly_eval.sh 壳的拼接格式一致(#2017)"},
        ],
    },
    # 400 文案:#1175 P2(65f3a5097)把 csv.Error 的 400 从「字段超长」特例改
    # 通用说法,routers/stream.py 与 test_main_routes.py 措辞同步过一轮;登记防回退特例说法。
    {
        "id": "csv-400-generic-copy",
        "why": "#1175 P2(65f3a5097):400 文案改通用说法后测试断言同步",
        "canonical": {"path": "backend/routers/stream.py",
                      "literal": "CSV could not be parsed",
                      "text": "CSV could not be parsed"},
        "mirrors": [
            {"path": "backend/tests/core/test_main_routes.py", "policy": "literal",
             "text": "CSV could not be parsed",
             "fix": "test_main_routes.py 的 400 文案断言须引用现通用说法(别回退「字段超长」特例)"},
        ],
    },
    # truncatedLines:#991(d978e4bec)插值参数漏 `?? 0`,tsc 红——插值调用点的
    # 缺省值形态是这张名单里唯一的代码形状面,用 usage-shape 核。
    {
        "id": "csv-truncated-lines",
        "why": "#991(d978e4bec):truncatedLines 插值参数漏 ?? 0,tsc 红",
        "canonical": {"path": ZH_LOCALE, "key": "csvExport.truncatedLines"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "csvExport.truncatedLines"},
            {"path": "frontend/src/LookupView.tsx", "policy": "usage-shape",
             "anchor": "csvExport.truncatedLines",
             "must_match": r"truncated\s*\?\?\s*0",
             "fix": "LookupView.tsx 里 truncatedLines 的插值参数必须带 `?? 0` 缺省(#991)"},
        ],
    },
    # threatcluster 署名许可串(#1459):条款是非商用 + 署名,与共享的
    # CC BY 4.0 文案不同源,专用 locale 键;csvExport 侧仍按 licenseKey
    # 出 BY-NC 提示格,SourcesPage 侧(#1808 回修)按 data_license 映射取串。
    {
        "id": "sources-attribution-license-threatcluster",
        "why": "#1459:threatcluster 进署名表,许可串按源专用(zh/en 同步)",
        "canonical": {"path": ZH_LOCALE, "key": "sources.detail.attributionLicenseThreatcluster"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.detail.attributionLicenseThreatcluster"},
            {"path": "frontend/src/components/csvExport.ts", "policy": "usage-shape",
             "anchor": "sources.detail.attributionLicenseThreatcluster",
             "must_match": r"licenseKey:\s*\"sources\.detail\.attributionLicenseThreatcluster\"",
             "fix": "csvExport.ts 的 threatcluster 署名条目必须带专用许可键 licenseKey(#1459)"},
            {"path": "frontend/src/pages/SourcesPage.tsx", "policy": "usage-shape",
             "anchor": "sources.detail.attributionLicenseThreatcluster",
             "must_match": r'"sources\.detail\.attributionLicenseThreatcluster"',
             "fix": "SourcesPage.tsx 的许可串映射表必须保留 threatcluster 专用键(#1459;#1808 起按 data_license 映射)"},
        ],
    },
    # #1808:来源页署名行改读后端 attribution 声明后,四个许可 locale 键
    # 以 data_license 映射表的形态在 SourcesPage 齐备(缺省 CC BY + 三个专用;
    # Onyphe 键 #1457、BY-NC 键 #1458 各自的既有登记组不动,本条只钉映射表)。
    {
        "id": "sources-attribution-license-map",
        "why": "#1808:署名行许可串改按 data_license 映射,映射表四键在 SourcesPage 齐备防漂移",
        "canonical": {"path": ZH_LOCALE, "key": "sources.detail.attributionLicense"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.detail.attributionLicense"},
            {"path": "frontend/src/pages/SourcesPage.tsx", "policy": "usage-shape",
             "anchor": "sources.detail.attributionLicense",
             "must_match": r'"sources\.detail\.attributionLicense\w*"',
             "fix": "SourcesPage.tsx 的 ATTRIBUTION_LICENSE_KEYS 映射表必须保留缺省 CC BY 键(#1808)"},
            {"path": "frontend/src/pages/SourcesPage.tsx", "policy": "usage-shape",
             "anchor": "sources.detail.attributionLicenseOnyphe",
             "must_match": r'"sources\.detail\.attributionLicenseOnyphe"',
             "fix": "SourcesPage.tsx 的 ATTRIBUTION_LICENSE_KEYS 映射表必须保留 ONYPHE 专用键(#1457;#1808)"},
            {"path": "frontend/src/pages/SourcesPage.tsx", "policy": "usage-shape",
             "anchor": "sources.detail.attributionLicenseByNc",
             "must_match": r'"sources\.detail\.attributionLicenseByNc"',
             "fix": "SourcesPage.tsx 的 ATTRIBUTION_LICENSE_KEYS 映射表必须保留 BY-NC 专用键(#1458;#1808)"},
        ],
    },
    # Attribution 手抄(#1460 评审 P2-4):smet.cz 署名 URL 同串落在源头注
    # 与手册附录(#1808 回修后 csvExport 的 smet_nrd 条目已删,评审 1878
    # P2-2);规范侧登记源头注,短语取 URL。literal 在规范侧是名单支持的
    # 形状(#1007 红线两条同式)。
    {
        "id": "smet-nrd-attribution-url",
        "why": "#1460 P2-4:smet.cz 署名 URL 三处手抄,登记防漂移",
        "canonical": {"path": "backend/ipdb/_sources/smet_nrd.py",
                      "literal": "https://smet.cz/nrd/",
                      "text": "https://smet.cz/nrd/"},
        "mirrors": [
            # #1808 回修:csvExport 的 smet_nrd 条目已删(两头都不服务,
            # 评审 1878 P2-2),镜像只剩两语手册;此处不再钉 csvExport.ts。
        ],
    },
    # URL 页签已关闭横幅(#1372):contrast_scan 的就绪自检串从 locale 取
    # (#1249 同型),调用形态由 usage-shape 钉住;手册两语没有横幅原句,
    # 不登记(P3-2,#1377 评审:原注释「手册两语转述句登记 keyphrase」与登记内容不符)。
    # #1677:详情层「内容未变」新行(设计件 §6-3:旧「内容年龄」行其实是
    # 本地文件年龄,已改名「本地文件年龄 / File age」,同一键改文案;
    # 新键内容未变 / Unchanged)zh/en 同步 + SourcesPage 引用形态钉住。
    {
        "id": "sources-detail-content-unchanged",
        "why": "#1677:详情层内容未变新行 + 内容年龄改名,zh/en 同步防漂移",
        "canonical": {"path": ZH_LOCALE, "key": "sources.detail.contentUnchanged"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.detail.contentUnchanged"},
            {"path": "frontend/src/pages/SourcesPage.tsx", "policy": "usage-shape",
             "anchor": "sources.detail.contentUnchanged",
             "must_match": r't\("sources\.detail\.contentUnchanged"\)',
             "min_hits": 1,
             "fix": "SourcesPage 的内容未变行必须经 sources.detail.contentUnchanged 键(#1677);手抄原文 → 零命中,红"},
        ],
    },
    {
        "id": "sources-keytype-banner",
        "why": "#1372:URL 页签已关闭横幅的 contrast 自检串同源登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.keyType.banner"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.keyType.banner"},
            {"path": "scripts/contrast_scan.py", "policy": "usage-shape",
             "anchor": '_text_raw["sources.keyType.banner"]',
             "must_match": r'KEYTYPE_BANNER_URL(?::\s*str)?\s*=\s*_text_raw\["sources\.keyType\.banner"\]\.replace',
             "min_hits": 1,
             "fix": "contrast_scan.py 的已关闭态自检串必须走 KEYTYPE_BANNER_URL(= locale 横幅模板替换 {type},#1372);手抄原文 → 零命中,红"},
        ],
    },
    # 运行期加减源(#1797 T4b):三个按钮文案同时出现在两份 locale 与测试
    # 断言里,登记防漂(zh 为 canon,en 同键镜像,测试文件双向现文案)。
    # 私源徽章(#1857):来源页行内徽章文案,两份 locale 同步 + 页面测试断言。
    {
        "id": "sources-private-chip",
        "why": "#1857:私源徽章文案 zh/en 同步防漂移",
        "canonical": {"path": ZH_LOCALE, "key": "sources.privateChip"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.privateChip"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的私源徽章断言须仍出现两个语种的现文案(#1857)"},
        ],
    },
    {
        "id": "sources-retention-behind",
        "why": "#1999:留档落后悬停文案 zh/en 同步防漂移",
        "canonical": {"path": ZH_LOCALE, "key": "sources.retention.behind"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.retention.behind"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的留档落后断言须仍出现两个语种的现文案(#1999)"},
        ],
    },
    {
        "id": "sources-retention-interrupted",
        "why": "#1999:留档中断悬停文案 zh/en 同步防漂移",
        "canonical": {"path": ZH_LOCALE, "key": "sources.retention.interrupted"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.retention.interrupted"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的留档中断断言须仍出现两个语种的现文案(#1999)"},
        ],
    },
    {
        "id": "sources-retention-long-running",
        "why": "#1999:留档进行过久悬停文案 zh/en 同步防漂移",
        "canonical": {"path": ZH_LOCALE, "key": "sources.retention.longRunning"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.retention.longRunning"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的留档进行过久断言须仍出现两个语种的现文案(#1999)"},
        ],
    },
    {
        "id": "sources-retention-anomaly",
        "why": "#1999 R1 裁决通过:留档纪元异常悬停文案 zh/en 同步防漂移",
        "canonical": {"path": ZH_LOCALE, "key": "sources.retention.anomaly"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.retention.anomaly"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的留档纪元异常断言须仍出现两个语种的现文案(#1999)"},
        ],
    },
    {
        "id": "sources-rescan-button",
        "why": "#1797 T4b:重新扫描按钮文案三处同源登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.rescan"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.rescan"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的重新扫描按钮断言须仍出现两个语种的现文案"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "重新扫描",
             "fix": "中文手册引用重新扫描按钮须用 locale 原词(#1837 T6 接续)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "Rescan",
             "fix": "英文手册引用重新扫描按钮须用 locale 原词(#1837 T6 接续)"},
            {"path": ".pi/skills/add-intel-source/SKILL.md", "policy": "literal",
             "from": "en", "text": "Rescan",
             "fix": "加源技能 Route A 第 3 步引用重新扫描按钮须用 locale 原词(#1860)"},
        ],
    },
    {
        "id": "sources-remove-button",
        "why": "#1797 T4b:数据目录源移除按钮文案三处同源登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.remove"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.remove"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的移除按钮断言须仍出现两个语种的现文案"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "移除",
             "fix": "中文手册引用移除按钮须用 locale 原词(#1837 T6 接续)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "Remove",
             "fix": "英文手册引用移除按钮须用 locale 原词(#1837 T6 接续)"},
            {"path": ".pi/skills/add-intel-source/SKILL.md", "policy": "literal",
             "from": "en", "text": "Remove",
             "fix": "加源技能引用移除按钮须用 locale 原词(#1860)"},
        ],
    },
    {
        "id": "sources-remove-confirm-button",
        "why": "#1797 T4b:确认移除按钮文案三处同源登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.removeConfirm"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.removeConfirm"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的确认移除按钮断言须仍出现两个语种的现文案"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "确认移除",
             "fix": "中文手册引用确认移除按钮须用 locale 原词(#1837 T6 接续)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "Confirm removal",
             "fix": "英文手册引用确认移除按钮须用 locale 原词(#1837 T6 接续)"},
        ],
    },
    # #1797 T4b 回修(P2-5):取消按钮 / 空目录提示行 / 变更源标签,同上三处落点
    # 登记(zh canon + en 同键 + 测试双向现文案)。
    {
        "id": "sources-remove-cancel-button",
        "why": "#1797 T4b 回修:移除取消按钮文案三处同源登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.removeCancel"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.removeCancel"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的取消按钮断言须仍出现两个语种的现文案"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "取消",
             "fix": "中文手册引用移除确认的取消按钮须用 locale 原词(#1837 T6 接续)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "Cancel",
             "fix": "英文手册引用移除确认的取消按钮须用 locale 原词(#1837 T6 接续)"},
        ],
    },
    {
        "id": "sources-rescan-empty",
        "why": "#1797 T4b 回修(P1-3):数据目录为空时面板空框的提示行登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.rescan.empty"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.rescan.empty"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的空目录提示行断言须仍出现两个语种的现文案"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "没有扫到任何源文件",
             "fix": "中文手册引用空目录提示须用 locale 原词(#1837 T6 接续)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "No source files were found",
             "fix": "英文手册引用空目录提示须用 locale 原词(#1837 T6 接续)"},
        ],
    },
    {
        "id": "sources-rescan-changed",
        "why": "#1797 T4b 回修(P2-5):变更源名单的标签键登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.rescan.changed"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.rescan.changed"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的变更源标签断言须仍出现两个语种的现文案"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "变更的源",
             "fix": "中文手册引用变更源标签须用 locale 原词(#1837 T6 接续)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "Changed sources",
             "fix": "英文手册引用变更源标签须用 locale 原词(#1837 T6 接续)"},
        ],
    },
    # #1837 T6 接续轮:手册引用的 12 个来源页原词各登记一份手册镜像
    # (zh 手册 literal 用 zh 原词,en 手册 literal from en 用 en 原词;
    # 已有组追加镜像,没有的组在此新建,一个原词只登记一处)。
    {
        "id": "sources-rescan-notapplied-manual",
        "why": "#1837 T6 接续:面板整批未生效提示词的手册镜像登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.rescan.notApplied"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.rescan.notApplied"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "这次扫描没有生效",
             "fix": "中文手册引用整批未生效提示须用 locale 原词(不带冒号,#1837 T6 接续)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "This scan did not take effect",
             "fix": "英文手册引用整批未生效提示须用 locale 原词(不带冒号,#1837 T6 接续)"},
        ],
    },
    {
        "id": "sources-rescan-status-added-manual",
        "why": "#1837 T6 接续:面板状态「新增」的手册镜像登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.rescan.status.added"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.rescan.status.added"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "新增",
             "fix": "中文手册引用面板新增状态须用 locale 原词(#1837 T6 接续)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "Added",
             "fix": "英文手册引用面板新增状态须用 locale 原词(#1837 T6 接续)"},
            {"path": ".pi/skills/add-intel-source/SKILL.md", "policy": "literal",
             "from": "en", "text": "Added",
             "fix": "加源技能 Route A 第 3 步引用面板新增状态须用 locale 原词(#1860)"},
        ],
    },
    {
        "id": "sources-rescan-status-updated-manual",
        "why": "#1837 T6 接续:面板状态「已更新」的手册镜像登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.rescan.status.updated"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.rescan.status.updated"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "已更新",
             "fix": "中文手册引用面板已更新状态须用 locale 原词(#1837 T6 接续)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "Updated",
             "fix": "英文手册引用面板已更新状态须用 locale 原词(#1837 T6 接续)"},
        ],
    },
    {
        "id": "sources-rescan-status-unchanged-manual",
        "why": "#1837 T6 接续:面板状态「未变」的手册镜像登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.rescan.status.unchanged"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.rescan.status.unchanged"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "未变",
             "fix": "中文手册引用面板未变状态须用 locale 原词(#1837 T6 接续)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "Unchanged",
             "fix": "英文手册引用面板未变状态须用 locale 原词(#1837 T6 接续)"},
        ],
    },
    {
        "id": "sources-rescan-status-error-manual",
        "why": "#1837 T6 接续:面板状态「有错，未生效」的手册镜像登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.rescan.status.error"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.rescan.status.error"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "有错，未生效",
             "fix": "中文手册引用面板有错状态须用 locale 原词(#1837 T6 接续)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "Error, not applied",
             "fix": "英文手册引用面板有错状态须用 locale 原词(#1837 T6 接续)"},
        ],
    },
    {
        "id": "sources-rescan-status-removed-manual",
        "why": "#1837 T6 接续:面板状态「已移除」的手册镜像登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.rescan.status.removed"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.rescan.status.removed"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "已移除",
             "fix": "中文手册引用面板已移除状态须用 locale 原词(#1837 T6 接续)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "Removed",
             "fix": "英文手册引用面板已移除状态须用 locale 原词(#1837 T6 接续)"},
        ],
    },
    {
        "id": "sources-rescan-status-superseded-manual",
        "why": "#1837 T6 接续:面板状态「被同名源顶替」的手册镜像登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.rescan.status.superseded"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.rescan.status.superseded"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "被同名源顶替",
             "fix": "中文手册引用面板顶替状态须用 locale 原词(#1837 T6 接续)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "Superseded by a same-name source",
             "fix": "英文手册引用面板顶替状态须用 locale 原词(#1837 T6 接续)"},
        ],
    },
    {
        "id": "sources-rescan-status-skipped-manual",
        "why": "#1837 T6 接续:面板状态「已跳过」的手册镜像登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.rescan.status.skipped"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.rescan.status.skipped"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "已跳过",
             "fix": "中文手册引用面板已跳过状态须用 locale 原词(#1837 T6 接续)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "Skipped",
             "fix": "英文手册引用面板已跳过状态须用 locale 原词(#1837 T6 接续)"},
        ],
    },
    # #1799 单元 2 回修(review-1799-u2 P1-4):残留清理一节的用户可见文案
    # 落在两份 locale + ResidueSection.test.tsx 字面断言,逐键登记防漂。
    # 测试断言写插值后的现文案,带占位符的键用 literal 片段点名(zh 片段从
    # zh 现文案取,en 片段 from: en)。
    {
        "id": "sources-residue-title",
        "why": "#1799 单元 2 回修(P1-4):残留一节节头键登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.residue.title"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.residue.title"},
            {"path": "frontend/src/components/__tests__/ResidueSection.test.tsx",
             "policy": "literal", "text": "已移除源留下的数据",
             "fix": "ResidueSection.test.tsx 须仍断言残留一节节头的中文现文案"},
            {"path": "frontend/src/components/__tests__/ResidueSection.test.tsx",
             "policy": "literal", "from": "en", "text": "Data left by removed sources",
             "fix": "ResidueSection.test.tsx 须仍断言残留一节节头的英文现文案"},
        ],
    },
    {
        "id": "sources-residue-note",
        "why": "#1799 单元 2 回修(P1-4):保留四样固定说明键登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.residue.note"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.residue.note"},
            {"path": "frontend/src/components/__tests__/ResidueSection.test.tsx",
             "policy": "literal", "text": "哈希留档、告警流水、运营台账、评估历史都会保留",
             "fix": "ResidueSection.test.tsx 须仍断言固定说明的中文现文案"},
            {"path": "frontend/src/components/__tests__/ResidueSection.test.tsx",
             "policy": "literal", "from": "en", "text": "Hash retention, alert log, ops ledger and eval history are kept",
             "fix": "ResidueSection.test.tsx 须仍断言固定说明的英文现文案"},
        ],
    },
    {
        "id": "sources-residue-purge",
        "why": "#1799 单元 2 回修(P1-4):清盘按钮键登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.residue.purge"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.residue.purge"},
            {"path": "frontend/src/components/__tests__/ResidueSection.test.tsx",
             "policy": "literal", "text": "清盘",
             "fix": "ResidueSection.test.tsx 须仍断言清盘按钮的中文现文案"},
            {"path": "frontend/src/components/__tests__/ResidueSection.test.tsx",
             "policy": "literal", "from": "en", "text": "Purge",
             "fix": "ResidueSection.test.tsx 须仍断言清盘按钮的英文现文案"},
        ],
    },
    {
        "id": "sources-residue-confirm-yes",
        "why": "#1799 单元 2 回修(P1-4):确认清盘按钮键登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.residue.confirmYes"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.residue.confirmYes"},
            {"path": "frontend/src/components/__tests__/ResidueSection.test.tsx",
             "policy": "literal", "text": "确认清盘",
             "fix": "ResidueSection.test.tsx 须仍断言确认清盘按钮的中文现文案"},
            {"path": "frontend/src/components/__tests__/ResidueSection.test.tsx",
             "policy": "literal", "from": "en", "text": "Confirm purge",
             "fix": "ResidueSection.test.tsx 须仍断言确认清盘按钮的英文现文案"},
        ],
    },
    {
        "id": "sources-residue-confirm-body",
        "why": "#1799 单元 2 回修(P1-4/P1-6):确认框正文键登记(不可恢复 + 服务端执行时重算)",
        "canonical": {"path": ZH_LOCALE, "key": "sources.residue.confirmBody"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.residue.confirmBody"},
            {"path": "frontend/src/components/__tests__/ResidueSection.test.tsx",
             "policy": "literal", "text": "不可恢复",
             "fix": "ResidueSection.test.tsx 须仍断言确认框正文的中文现文案(不可恢复)"},
            {"path": "frontend/src/components/__tests__/ResidueSection.test.tsx",
             "policy": "literal", "from": "en", "text": "irreversible",
             "fix": "ResidueSection.test.tsx 须仍断言确认框正文的英文现文案(irreversible)"},
        ],
    },
    {
        "id": "sources-residue-purged",
        "why": "#1799 单元 2 回修(P1-4):清盘完成提示键登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.residue.purged"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.residue.purged"},
            {"path": "frontend/src/components/__tests__/ResidueSection.test.tsx",
             "policy": "literal", "text": "已清盘，释放",
             "fix": "ResidueSection.test.tsx 须仍断言清盘完成提示的中文现文案"},
            {"path": "frontend/src/components/__tests__/ResidueSection.test.tsx",
             "policy": "literal", "from": "en", "text": "Purged, freed",
             "fix": "ResidueSection.test.tsx 须仍断言清盘完成提示的英文现文案"},
        ],
    },
    {
        "id": "sources-residue-still-on-disk",
        "why": "#1799 单元 2 回修(P1-4):「数据还在盘上」提示行键登记",
        "canonical": {"path": ZH_LOCALE, "key": "sources.residue.stillOnDisk"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.residue.stillOnDisk"},
            {"path": "frontend/src/components/__tests__/ResidueSection.test.tsx",
             "policy": "literal", "text": "的数据还在盘上",
             "fix": "ResidueSection.test.tsx 须仍断言提示行的中文现文案"},
            {"path": "frontend/src/components/__tests__/ResidueSection.test.tsx",
             "policy": "literal", "from": "en", "text": "is still on disk",
             "fix": "ResidueSection.test.tsx 须仍断言提示行的英文现文案"},
        ],
    },
    # 源选择器「按源授权」句(P3-2,#1377 评审):zh 手册转述句含词条短语
    # (少「按源授权：」前缀,且标点半角化,不逐字 → literal 点名无标差短语);
    # en 手册写「the key」,词条是「this key」,手册已改同词并一并登记防漂。
    {
        "id": "sources-picker-accessnote",
        "why": "#1372 评审 P3-2:选择器 accessNote 的手册转述句登记防漂",
        "canonical": {"path": ZH_LOCALE, "key": "sources.picker.accessNote"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "sources.picker.accessNote"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "这把 key 就能查它的所有类型",
             "fix": "中文手册转述句须保留词条短语「这把 key 就能查它的所有类型」(#1372 评审 P3-2)"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "picking a source lets this key query every type it provides",
             "fix": "英文手册转述句须用词条同词 this key(#1372 评审 P3-2)"},
        ],
    },
    {
        "id": "second-edge-attribution",
        "why": "#1433:CC BY 4.0 署名串逐字同步(许可合规文案,漂移该红)",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": SECOND_EDGE_ATTRIBUTION,
                      "text": SECOND_EDGE_ATTRIBUTION},
        "mirrors": [
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": SECOND_EDGE_ATTRIBUTION,
             "fix": "中文手册的 Second Edge 署名串须逐字保留英文原文(#1433)"},
            {"path": "backend/ipdb/_sources/second_edge_intel.py",
             "policy": "literal",
             "text": SECOND_EDGE_ATTRIBUTION,
             "fix": "源模块的 Second Edge 署名串常量须与手册附录逐字一致(#1433)"},
        ],
    },
    # #1007 红线成文句(所有者 2026-12-18 定稿,design.md 附录 B.1 原文):zh
    # 三处(doc/CONTEXT.md 开头 / README.zh-CN.md 演示提示下 / MANUAL.zh-CN.md
    # 开头介绍与解析器节)、en 两处(README.md / MANUAL.md),一字不改,登记防漂。
    # 注 1:这两组规范侧不是 locale 键(句子只在文档文件里),镜像走 literal
    # (csv-400-generic-copy 同型,规范侧 literal == text 整句受保护)——
    # canonical-text/same-key 机器都假定 canon["key"] 存在,混用会在漂移矩阵
    # 测试里 KeyError(2026-12-18 CI 红修正)。
    # 注 2:literal 策略只核存在、不核份数(_contains 逐行子串命中一次即过),
    # 手册第二落点被删但另一处留着时门不会红。
    {
        "id": "redline-outbound-zh",
        "why": "#1007:红线成文中文句多落点登记防漂",
        "canonical": {"path": "doc/CONTEXT.md",
                      "literal": ZH_REDLINE,
                      "text": ZH_REDLINE},
        "mirrors": [
            {"path": "README.zh-CN.md", "policy": "literal",
             "text": ZH_REDLINE,
             "fix": "README.zh-CN.md 的红线中文句须保持 B.1 原文(#1007)"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": ZH_REDLINE,
             "fix": "MANUAL.zh-CN.md 的红线中文句须保持 B.1 原文(#1007)"},
        ],
    },
    {
        "id": "redline-outbound-en",
        "why": "#1007:红线成文英文句多落点登记防漂",
        "canonical": {"path": "README.md",
                      "literal": EN_REDLINE,
                      "text": EN_REDLINE},
        "mirrors": [
            {"path": "doc/MANUAL.md", "policy": "literal",
             "text": EN_REDLINE,
             "fix": "MANUAL.md 的红线英文句须保持 B.1 原文(#1007)"},
        ],
    },
    # #1333(2026-12-19 裁 A1)同起点审计话术:开关未设时轮报「没做的检查」
    # 人话句的盘点去向短语,规范侧在 round-report.mjs(NOT_DONE_HUMAN),镜像
    # 落点 = steps.mjs skip reason / spawn 契约 default / ops cron 头注 /
    # round-report 测试断言与 08b 夹具 / contrast 扫描夹具 / 前端报告夹具与
    # 页面测试。改话术必须整组一起改(lesson:#1127 的「生产应设 1」与 12-02
    # 裁决相反,就是单点漂出来的)。
    {
        "id": "ops-notdone-same-start-audit",
        "why": "#1333:同起点审计未开话术多落点登记防漂(盘点去向:开发机月轮腿,不再说「生产应设 1」)",
        "canonical": {"path": "ops/pipeline-core/pipeline/round-report.mjs",
                      "literal": "同起点盘点在开发机月轮腿按月跑",
                      "text": "同起点盘点在开发机月轮腿按月跑"},
        "mirrors": [
            {"path": "ops/pipeline-core/pipeline/steps.mjs", "policy": "literal",
             "text": "同起点盘点在开发机月轮腿按月跑",
             "fix": "steps.mjs 的 skip reason 须与轮报人话句同向(#1333 盘点在月轮腿)"},
            {"path": "ops/pipeline-core/spawn-contract.mjs", "policy": "literal",
             "text": "同起点盘点在开发机月轮腿按月跑",
             "fix": "spawn 契约 IP_RADAR_SAME_START_AUDIT default 描述须与话术同向(#1333)"},
            {"path": "deploy/ops-cron-v2.sh", "policy": "literal",
             "text": "同起点盘点在开发机月轮腿按月跑",
             "fix": "ops-cron 头注审计面段须写「盘点在月轮腿」,不许再写「要开:compose 加 1」(#1333)"},
            {"path": "ops/pipeline-core/tests/round-report.test.mjs", "policy": "literal",
             "text": "同起点盘点在开发机月轮腿按月跑",
             "fix": "round-report 测试断言的人话句须随规范文案同步(#1333)"},
            {"path": "ops/pipeline-core/tests/fixtures/round-report/2026-12-05-1900-health/08b-same-start-audit.json", "policy": "literal",
             "text": "同起点盘点在开发机月轮腿按月跑",
             "fix": "08b 夹具 reason 须与 steps.mjs 现行 reason 同形(#1333)"},
            {"path": "scripts/contrast_scan.py", "policy": "literal",
             "text": "同起点盘点在开发机月轮腿按月跑",
             "fix": "contrast 扫描夹具的没做检查行须随轮报生成器口径(#1333)"},
            {"path": "frontend/src/__fixtures__/ops-reports/2026-12-05-1900-health.md", "policy": "literal",
             "text": "同起点盘点在开发机月轮腿按月跑",
             "fix": "前端报告夹具的没做检查行须随轮报生成器口径(#1333)"},
            {"path": "frontend/src/pages/__tests__/OpsPackagesSection.test.tsx", "policy": "literal",
             "text": "同起点盘点在开发机月轮腿按月跑",
             "fix": "OpsPackagesSection 测试断言须随规范文案同步(#1333)"},
        ],
    },
    # E4b 待核清单核对须知(#1412 评审 P2-7):「每条逐字记 basis」改
    # 「逐条记 basis」——「逐字」读起来像要求原样抄出处/依据,设计稿与
    # 任务书口径是逐条记;清单 JSON 与测试断言两处落点登记防回退。
    {
        "id": "e4b-worklist-basis-notice",
        "why": "#1412 评审 P2-7:「逐字记 basis」改「逐条记 basis」,须知与测试断言同步",
        "canonical": {"path": "backend/ipdb/_eval/key_verdict_worklist.py",
                      "literal": "逐条记 basis",
                      "text": "逐条记 basis"},
        "mirrors": [
            {"path": "backend/tests/eval/test_key_verdict_worklist.py",
             "policy": "literal",
             "text": "逐条记 basis",
             "fix": "test_key_verdict_worklist.py 的须知断言须用现措辞「逐条记 basis」(别回退「逐字」)"},
        ],
    },
    # 发现轮门文案(#1445 评审 P2-3):G_ENQUEUE / G_MEASURE 通过原因改用
    # 「独占率」后,ops 轮报夹具、前端报告夹具与前端页面测试三处镜像登记防漂。
    {
        "id": "discover-gate-enqueue-reason",
        "why": "#1445:门槛话术「排他率」改「独占率」,门字面量与夹具/前端测试同步",
        "canonical": {"path": "ops/pipeline-core/pipeline/gates.mjs",
                      "literal": "门槛=独占率≥",
                      "text": "门槛=独占率≥"},
        "mirrors": [
            {"path": "ops/pipeline-core/tests/fixtures/round-report/2026-12-05-0500-discover/gates.json",
             "policy": "literal", "text": "门槛=独占率≥",
             "fix": "轮报 gates.json 夹具的 G_ENQUEUE reason 须随 gates.mjs 现行文案(#1445)"},
            {"path": "frontend/src/__fixtures__/ops-reports/2026-12-05-0500-discover.md",
             "policy": "literal", "text": "门槛=独占率≥",
             "fix": "前端报告夹具 G_ENQUEUE 行须随 gates.mjs 现行文案(#1445)"},
            {"path": "frontend/src/pages/__tests__/opsReport.test.ts",
             "policy": "literal", "text": "门槛=独占率≥",
             "fix": "opsReport 测试断言须随 gates.mjs 现行文案(#1445)"},
        ],
    },
    {
        "id": "discover-gate-measure-reason",
        "why": "#1445:测量门话术「排他率」改「独占率」,门字面量与夹具/前端测试同步",
        "canonical": {"path": "ops/pipeline-core/pipeline/gates.mjs",
                      "literal": "存在性+独占率宿主复算全符",
                      "text": "存在性+独占率宿主复算全符"},
        "mirrors": [
            {"path": "ops/pipeline-core/tests/fixtures/round-report/2026-12-05-0500-discover/gates.json",
             "policy": "literal", "text": "存在性+独占率宿主复算全符",
             "fix": "轮报 gates.json 夹具的 G_MEASURE reason 须随 gates.mjs 现行文案(#1445)"},
            {"path": "frontend/src/__fixtures__/ops-reports/2026-12-05-0500-discover.md",
             "policy": "literal", "text": "存在性+独占率宿主复算全符",
             "fix": "前端报告夹具 G_MEASURE 行须随 gates.mjs 现行文案(#1445)"},
            {"path": "frontend/src/pages/__tests__/opsReport.test.ts",
             "policy": "literal", "text": "存在性+独占率宿主复算全符",
             "fix": "opsReport 测试断言须随 gates.mjs 现行文案(#1445)"},
        ],
    },
    # #1458:BY-NC 许可文案(artex_ioc_feed 接入,与缺省 attributionLicense 的
    # CC BY 4.0 区分);zh/en 两个 locale 键 + SourcesPage 测试断言同步。
    {
        "id": "attribution-license-by-nc",
        "why": "#1458:artex_ioc_feed 接入,CC BY-NC 4.0 专属许可文案,防被缺省 CC BY 文案顶掉",
        "canonical": {"path": ZH_LOCALE, "key": "sources.detail.attributionLicenseByNc"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key",
             "key": "sources.detail.attributionLicenseByNc"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的 BY-NC 许可断言须仍出现两个语种的现文案"},
        ],
    },
    # CSV 导出署名行的非商用提示(#1458 评审 P2-4):csvExport.ts 生成、
    # ExportCsv.test.ts 钉死,改一处漏多处 → 登记防漂。
    {
        "id": "csv-attribution-by-nc-notice",
        "why": "#1458 评审 P2-4:BY-NC 源导出署名行带非商用提示,生成与测试断言两处各一份",
        "canonical": {"path": "frontend/src/components/csvExport.ts",
                      "literal": "CC BY-NC 4.0 (non-commercial)",
                      "text": "CC BY-NC 4.0 (non-commercial)"},
        "mirrors": [
            {"path": "frontend/src/components/ExportCsv.test.ts", "policy": "literal",
             "text": "CC BY-NC 4.0 (non-commercial)",
             "fix": "ExportCsv.test.ts 的 BY-NC 提示格断言须引用现文案"},
        ]},
    # CSV 导出署名行的 GPL-3.0 提示格(#1805 Q12,所有者裁 2026-12-23):
    # csvExport.ts 生成、ExportCsv.test.ts 钉死,改一处漏多处 → 登记防漂
    # (写法与上一组 BY-NC 提示格同;措辞与详情层 en 文案 attributionLicenseGpl3 同源)。
    {
        "id": "csv-attribution-gpl-notice",
        "why": "#1805 Q12:GPL-3.0 源导出署名行带 copyleft 提示,生成与测试断言两处各一份",
        "canonical": {"path": "frontend/src/components/csvExport.ts",
                      "literal": "GPL-3.0 (redistribution must include the license text and attribution)",
                      "text": "GPL-3.0 (redistribution must include the license text and attribution)"},
        "mirrors": [
            {"path": "frontend/src/components/ExportCsv.test.ts", "policy": "literal",
             "text": "GPL-3.0 (redistribution must include the license text and attribution)",
             "fix": "ExportCsv.test.ts 的 GPL 提示格断言须引用现文案"},
        ]},
    # 带「域名 / URL / 哈希行的源」名单句(#1450 评审 P1-1):MANUAL 双语「带域名 / URL / 哈希行的
    # 源」句——中文漏改(仍五个、英文已六个)两道门都没抓到。双语各一组:
    # literal 策略的镜像点名短语必须仍是规范现文案子串,跨语种两串不同文
    # 塞同一组会成空 check(2026-12-19 实踩),所以 zh/en 各自一组存在性
    # 钉；新「带域名 / URL / 哈希行的源」源进名单时双语两句必须一起改(两闸同时红)。
    # #2013 起 literal_re 捕数字槽:数字真伪由 check_source_counts 派生腿管,
    # 这里只钉骨架仍在 + zh/en 数字一致(number_same_as 成对)。
    {
        "id": "keyed-roster-sentence-zh",
        "why": "#1450 评审 P1-1:「带域名 / URL / 哈希行的源」名单句 zh 漏改(五/六不一致)登记防漂",
        "canonical": {"path": "doc/MANUAL.zh-CN.md",
                      "literal": "threatdefence、threatcluster、artex_ioc_feed 与 unit42_timely_iocs 自己也有 IP 行,其余十九家都没有",
                      "text": "threatdefence、threatcluster、artex_ioc_feed 与 unit42_timely_iocs 自己也有 IP 行,其余十九家都没有"},
        "literal_re": r"threatdefence、threatcluster、artex_ioc_feed 与 unit42_timely_iocs 自己也有 IP 行,其余([0-9一二三四五六七八九十]+)家都没有",
        "number_same_as": "keyed-roster-sentence-en",
        "mirrors": [],
    },
    # 证据索引句(#1576 评审 P2-1):MANUAL 双语「带证据索引的源」句
    # ——en 漏 sgitf_ai_agents(16/17 不一致)同 #1450 案。双语各一组
    # 存在性钉,证据索引源名单变动时两句必须一起改。
    {
        "id": "evidence-index-sentence-zh",
        "why": "#1576 评审 P2-1:「带证据索引的源」句登记防漂(en 曾 16/17 不一致)",
        "canonical": {"path": "doc/MANUAL.zh-CN.md",
                      "literal": "二十三个带证据索引的源",
                      "text": "二十三个带证据索引的源"},
        "literal_re": r"([0-9一二三四五六七八九十]+)个带证据索引的源",
        "number_same_as": "evidence-index-sentence-en",
        "mirrors": [],
    },
    {
        "id": "evidence-index-sentence-en",
        "why": "#1576 评审 P2-1:「带证据索引的源」句 en 落点登记防漂",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": "The twenty-three sources with an evidence index",
                      "text": "The twenty-three sources with an evidence index"},
        "literal_re": r"The ([a-z-]+) sources with an evidence index",
        "number_same_as": "evidence-index-sentence-zh",
        "mirrors": [],
    },
    {
        "id": "keyed-roster-sentence-en",
        "why": "#1450 评审 P1-1:「带域名 / URL / 哈希行的源」名单句 en 落点登记防漂(同 zh 组一起改)",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": "threatdefence, threatcluster, artex_ioc_feed and unit42_timely_iocs also carry IP rows, the other nineteen carry none",
                      "text": "threatdefence, threatcluster, artex_ioc_feed and unit42_timely_iocs also carry IP rows, the other nineteen carry none"},
        "literal_re": r"threatdefence, threatcluster, artex_ioc_feed and unit42_timely_iocs also carry IP rows, the other ([a-z-]+) carry none",
        "number_same_as": "keyed-roster-sentence-zh",
        "mirrors": [],
    },
    # URL 证据记法句(#1456 评审 P2-5):MANUAL 双语「URL 证据的记法」句
    # ——en 漏 phishunt(phishunt.py 派生主机域键)同 #1450 案。双语各一组
    # 存在性钉,源名单变动时两句必须一起改。
    {
        "id": "url-evidence-filing-sentence-zh",
        "why": "#1456 评审 P2-5:URL 证据记法句 zh 落点登记防漂",
        "canonical": {"path": "doc/MANUAL.zh-CN.md",
                      "literal": "URL 证据的记法各源不同:URLhaus、phishunt 和 threatdefence 同时记到 URL 和主机域名上",
                      "text": "URL 证据的记法各源不同:URLhaus、phishunt 和 threatdefence 同时记到 URL 和主机域名上"},
        "mirrors": [],
    },
    {
        "id": "url-evidence-filing-sentence-en",
        "why": "#1456 评审 P2-5:URL 证据记法句 en 补 phishunt 后落点登记防漂(同 zh 组一起改)",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": "Sources differ in how URL evidence is filed: URLhaus, phishunt and threatdefence file it under both the URL key and the host's domain",
                      "text": "Sources differ in how URL evidence is filed: URLhaus, phishunt and threatdefence file it under both the URL key and the host's domain"},
        "mirrors": [],
    },
    # #1447 非 IP 属性通道:芯片文案「域名注册日/Registered」——same-key 到
    # en.json;assetChips.test.ts 用 canonical-each(zh 词表值在镜像注释里,
    # en 值在 LABELS 表);手册两语「属性与短路」节各转述一处。
    {
        "id": "attr-domain-reg-date-chip",
        "why": "#1447:属性槽芯片文案定稿「域名注册日/Registered」,防槽名/措辞漂",
        "canonical": {"path": ZH_LOCALE, "key": "asset.domain_reg_date"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "asset.domain_reg_date"},
            {"path": "frontend/src/components/__tests__/assetChips.test.ts",
             "policy": "canonical-each",
             "fix": "assetChips.test.ts 文本集合须仍出现两个语种的现芯片文案(zh 在 #1447 注释,en 在 LABELS)"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "keyphrase",
             "fix": "手册「属性与短路」节转述句需含现芯片文案关键短语"},
            {"path": "doc/MANUAL.md", "policy": "canonical-text", "from": "en",
             "fix": "英文手册「Attributes & short-circuits」节需引用现芯片文案"},
        ],
    },
    # #1447 详情面板说明句:「属性不是指控」说在明面(裁决 R2);en 手册逐字引用
    # 现文案(canonical-text from en),zh 手册转述关键短语。
    {
        "id": "attr-domain-reg-note",
        "why": "#1447:属性区块说明句定稿,防「属性≠指控」措辞漂",
        "canonical": {"path": ZH_LOCALE, "key": "result.observable.domainAttrsNote"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "result.observable.domainAttrsNote"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "keyphrase",
             "fix": "手册转述句需含现说明句关键短语(注册日来自);P1-1(review-1473)定稿句「每日新注册的域名」不含退役词子串「注册域」,不再需要 chars 截短"},
            {"path": "doc/MANUAL.md", "policy": "canonical-text", "from": "en",
             "fix": "英文手册需逐字引用现 en 说明句"},
        ],
    },
    # #1447 详情区块标题「域名属性 / Domain attributes」(P3-1,review-1473):
    # 落两份词典、面板测试、手册两语、CHANGELOG,按「新的多处落点登记」入表。
    {
        "id": "attr-domain-title",
        "why": "#1447:详情区块标题定稿「域名属性/Domain attributes」,防区块名漂",
        "canonical": {"path": ZH_LOCALE, "key": "result.observable.domainAttrsTitle"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "result.observable.domainAttrsTitle"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "keyphrase",
             "fix": "手册「属性与短路」节转述句需含现区块标题「域名属性」"},
            {"path": "doc/MANUAL.md", "policy": "canonical-text", "from": "en",
             "fix": "英文手册需逐字引用现 en 区块标题"},
        ],
    },
    # #1457:ONYPHE 署名许可文案(sgitf_ai_agents 接入,站点无明示许可,
    # 不套 CC BY 缺省文案);zh/en 两个 locale 键 + SourcesPage 测试断言同步。
    {
        "id": "attribution-license-onyphe",
        "why": "#1457:sgitf_ai_agents 接入,无明示许可、转载须署名 ONYPHE,防被缺省 CC BY 文案顶掉",
        "canonical": {"path": ZH_LOCALE, "key": "sources.detail.attributionLicenseOnyphe"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key",
             "key": "sources.detail.attributionLicenseOnyphe"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的 ONYPHE 许可断言须仍出现两个语种的现文案"},
        ],
    },
    # #1511 T4 查询期打标:热门域说明句(「被联系/被列 ≠ 主机本身恶意」);
    # 面板测试双语断言、手册两语与 #1490 CDN 说明合写一段。
    {
        "id": "popular-host-notice",
        "why": "#1511 T4:热门域说明句定稿,防「被联系/被列≠恶意」措辞漂",
        "canonical": {"path": ZH_LOCALE, "key": "popularHost.notice"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "popularHost.notice"},
            {"path": "frontend/src/components/__tests__/ObservableDetailPanel.test.tsx",
             "policy": "canonical-each",
             "fix": "ObservableDetailPanel.test.tsx 的热门域说明断言须仍出现两个语种的现文案"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "canonical-text", "from": "zh",
             "fix": "中文手册需逐字引用现 zh 说明句(评审 1540 P3-3:转述句与词表措辞漂);与 #1490 CDN 说明同段"},
            {"path": "doc/MANUAL.md", "policy": "canonical-text", "from": "en",
             "fix": "英文手册需逐字引用现 en 说明句;与 #1490 CDN note 同段"},
        ],
    },
    # #1511 T4:热门域芯片文案「公共服务主机 / Popular service host」;
    # assetChips.test.ts 双语(LABELS en + 注释 zh)。
    {
        "id": "popular-host-chip",
        "why": "#1511 T4:热门域芯片文案定稿,防槽名/措辞漂",
        "canonical": {"path": ZH_LOCALE, "key": "asset.popular_host"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "asset.popular_host"},
            {"path": "frontend/src/components/__tests__/assetChips.test.ts",
             "policy": "canonical-each",
             "fix": "assetChips.test.ts 文本集合须仍出现两个语种的现芯片文案(zh 在 #1511 注释,en 在 LABELS)"},
        ],
    },
    # #1586:管理台 tab 数句——手册双语各一组存在性钉(跨语种两串不同文,
    # 同组会成空 check,同 keyed-roster-sentence 判例);tab 数变动时双语两句必须一起改。
    {
        "id": "admin-tabs-intro-zh",
        "why": "#1586:「登录后是三个 tab」过时改五 tab,zh 落点登记防漂",
        "canonical": {"path": "doc/MANUAL.zh-CN.md",
                      "literal": "登录后是五个 tab",
                      "text": "登录后是五个 tab"},
        "mirrors": [],
    },
    {
        "id": "admin-tabs-intro-en",
        "why": "#1586:「three tabs」过时改 five tabs,en 落点登记防漂(同 zh 组一起改)",
        "canonical": {"path": "doc/MANUAL.md",
                      "literal": "After sign-in you get five tabs",
                      "text": "After sign-in you get five tabs"},
        "mirrors": [],
    },
    # #1586:运营 tab 名(locale 键 admin.tab.ops)与手册两语转述;tab 改名时
    # locale 与手册两语四处同步。
    {
        "id": "admin-tab-ops-label",
        "why": "#1586:管理台运营 tab 名(locale+手册两语)登记防漂",
        "canonical": {"path": ZH_LOCALE, "key": "admin.tab.ops"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "admin.tab.ops"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "keyphrase",
             "fix": "手册「运营(Operations)」节转述需含现 tab 名「运营」"},
            {"path": "doc/MANUAL.md", "policy": "canonical-text", "from": "en",
             "fix": "英文手册 Operations 节需引用现 en tab 名"},
        ],
    },
    # #2135 U3:导出 tab 名(locale 键 admin.tab.export;手册面归 U4,此处只登双语 locale)
    {
        "id": "admin-tab-export-label",
        "why": "#2135 U3:管理台导出 tab 名(双语 locale)登记防漂",
        "canonical": {"path": ZH_LOCALE, "key": "admin.tab.export"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "admin.tab.export"},
        ],
    },
    # #2135 U3:「仅限自用,不要再分发」页面声明(locale 键 export.selfUse;
    # 后端导出文件头同句在 backend/ipdb/_units_export.py 的 SELF_USE_ZH)
    {
        "id": "admin-export-self-use",
        "why": "#2135 U3:导出页自用声明(双语 locale + 后端文件头 SELF_USE_ZH 同句)",
        "canonical": {"path": ZH_LOCALE, "key": "export.selfUse"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "export.selfUse"},
            {"path": "backend/ipdb/_units_export.py", "policy": "literal",
             "text": "仅限自用,不要再分发"},
            # R3-7:英文自用声明也是同一句多处出现,登记 literal 镜像防漂
            {"path": "backend/ipdb/_units_export.py", "policy": "literal", "from": "en",
             "text": "personal use only — do not redistribute"},
        ],
    },
    # #2135 U2/U3:无表 404 文案(locale 键 export.noTable 带句号;后端
    # _NO_TABLE_MSG 不带句号,literal 登记公共子串对齐)
    {
        "id": "admin-export-no-table",
        "why": "#2135 U2/U3:导出无表 404 文案(zh locale 与后端 _NO_TABLE_MSG 同句)",
        "canonical": {"path": ZH_LOCALE, "key": "export.noTable"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "export.noTable"},
            {"path": "backend/routers/export.py", "policy": "literal",
             "text": "还没有扫描出来的表"},
        ],
    },
    # #1667:哈希结论第四词 hashConclusion.suspicious(locale 键 + 前端测试
    # 断言);词面改动时 locale 与测试同步。
    {
        "id": "hash-conclusion-suspicious",
        "why": "#1667:哈希结论加 suspicious 档,locale 键与前端测试断言登记防漂",
        "canonical": {"path": ZH_LOCALE, "key": "hashConclusion.suspicious"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "hashConclusion.suspicious"},
            {"path": "frontend/src/components/__tests__/ResultTableHash.test.tsx",
             "policy": "literal", "from": "en", "text": "Suspicious",
             "fix": "ResultTableHash.test.tsx 须仍用现 en 文案断言可疑哈希顶层(#1667)"},
            {"path": "frontend/src/components/__tests__/ObservableDetailPanel.test.tsx",
             "policy": "literal", "from": "en", "text": "Suspicious",
             "fix": "ObservableDetailPanel.test.tsx 须仍用现 en 文案断言可疑哈希详情牌(#1667)"},
        ],
    },
    # #1740:上传体帽 50→16MiB,tooLarge / tooLargeHint 双语文案带数字,
    # 组件阈值与测试断言同改;登记防再漂(FileUpload.test.tsx 只断 zh,
    # 镜像走 canonical-text from zh;en 键在 same-key 策略里只核存在)。
    {
        "id": "file-upload-too-large",
        "why": "#1740:上传体帽 16MiB 的 tooLarge 文案(双语 locale + 测试断言同改)",
        "canonical": {"path": ZH_LOCALE, "key": "fileUpload.tooLarge"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "fileUpload.tooLarge"},
            {"path": "frontend/src/components/__tests__/FileUpload.test.tsx",
             "policy": "canonical-text",
             "fix": "FileUpload.test.tsx 大小拒绝断言须仍用现 zh 文案(文件超过 16MB 限制)"},
        ],
    },
    {
        "id": "file-upload-too-large-hint",
        "why": "#1740:上传体帽 16MiB 的 tooLargeHint 文案(双语 locale + 测试断言同改)",
        "canonical": {"path": ZH_LOCALE, "key": "fileUpload.tooLargeHint"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "fileUpload.tooLargeHint"},
            {"path": "frontend/src/components/__tests__/FileUpload.test.tsx",
             "policy": "canonical-text",
             "fix": "FileUpload.test.tsx 下一步提示断言须仍用现 zh 文案(换一个 16MB 以内的文件再试)"},
        ],
    },
    # #1747 评审 P1-2:许可停用源详情层的「停用原因」行(locale 键两个:
    # 行标签 + license 原因串;SourcesPage 详情层渲染 + 前端测试断言同步)。
    {
        "id": "sources-disabled-reason-label",
        "why": "#1747:停用原因行标签,zh/en locale 与前端测试登记防漂",
        "canonical": {"path": ZH_LOCALE, "key": "sources.detail.disabledReason"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key",
             "key": "sources.detail.disabledReason"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的停用原因行断言须仍出现两个语种的现文案"},
        ],
    },
    {
        "id": "sources-disabled-reason-license",
        "why": "#1747:许可停用源的原因串,zh/en locale 与前端测试登记防漂",
        "canonical": {"path": ZH_LOCALE,
                      "key": "sources.detail.disabledReason.license"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key",
             "key": "sources.detail.disabledReason.license"},
            {"path": "frontend/src/pages/__tests__/SourcesPage.test.tsx",
             "policy": "canonical-each",
             "fix": "SourcesPage.test.tsx 的许可停用原因断言须仍出现两个语种的现文案"},
        ],
    },
    # #1837 T6(review-1837-r2 P2-14):「全部源」开关(locale 键
    # admin.keys.allSources)与两份手册转述;开关改名时 locale 与手册两语四处同步。
    {
        "id": "admin-keys-all-sources",
        "why": "#1837:管理台 API Keys「全部源」开关(locale+手册两语)登记防漂",
        "canonical": {"path": ZH_LOCALE, "key": "admin.keys.allSources"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key",
             "key": "admin.keys.allSources"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "全部源",
             "fix": "手册 §5 API Keys 的「全部源」开关转述需仍含现开关名"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "All sources",
             "fix": "英文手册 API Keys 节的 All sources 开关转述需仍含现开关名"},
            {"path": ".pi/skills/add-intel-source/SKILL.md", "policy": "literal",
             "from": "en", "text": "All sources",
             "fix": "加源技能 Route A 第 4 步转述「全部源」开关须用 locale 原词(#1860)"},
        ],
    },
    # #1837 第三轮(review-1837-r2 P2-15):手册 §8 第四条转述换池失败
    # 的面板原词;locale 改名时手册两语四处同步。
    {
        "id": "sources-rescan-pool-failed",
        "why": "#1837:批查询进程池换失败的面板提示(locale+手册两语)登记防漂",
        "canonical": {"path": ZH_LOCALE, "key": "sources.rescan.poolFailed"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key",
             "key": "sources.rescan.poolFailed"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "literal",
             "text": "批查询用的进程池没有换成新池，新加的源要等下次重启才能在批查询里查到：",
             "fix": "手册换池失败条目的面板原词需仍与现 locale 一致"},
            {"path": "doc/MANUAL.md", "policy": "literal", "from": "en",
             "text": "The batch-query worker pool was not swapped for the new one; newly added sources only become queryable in batch mode after the next restart: ",
             "fix": "英文手册换池失败条目的面板原词需仍与现 locale 一致"},
        ],
    },
    {
        "id": "dbstatus-rebuild-pending",
        "why": "#1985:物化落后源数文案(locale 双语 + DbStatusBar 测试断言)登记防漂",
        "canonical": {"path": ZH_LOCALE, "key": "dbStatus.rebuildPending"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key",
             "key": "dbStatus.rebuildPending"},
            {"path": "frontend/src/components/__tests__/DbStatusBar.test.tsx",
             "policy": "canonical-each",
             "fix": "DbStatusBar.test.tsx 的重建排队断言须仍出现两个语种的现文案(#1985)"},
        ],
    },
    {
        "id": "ops-notdone-anchor-sweep",
        "why": "#2058 卡 8 R1c:锚巡检降级(巡检命令失败)的人话句,轮报生成器与断言测试两处同句防漂",
        "canonical": {"path": "ops/pipeline-core/pipeline/round-report.mjs",
                      "literal": "锚巡检这轮没跑成(巡检命令失败):没有锚巡检读数,门按旁路记,巡检的出口也没触发。",
                      "text": "锚巡检这轮没跑成(巡检命令失败):没有锚巡检读数,门按旁路记,巡检的出口也没触发。"},
        "mirrors": [
            {"path": "ops/pipeline-core/tests/round-report.test.mjs", "policy": "literal",
             "text": "锚巡检这轮没跑成(巡检命令失败):没有锚巡检读数,门按旁路记,巡检的出口也没触发。",
             "fix": "round-report 测试断言的人话句须随规范文案同步(改句子时两处一起改)"},
        ],
    },
    # #2101:两处留档读数交叉核对(命令行 status 对 /api/db-status 那条路)的三句,
    # 轮报生成器与断言测试两处同句防漂。
    {
        "id": "ops-retention-crosscheck-mismatch",
        "why": "#2101:两处读数不一致逐源行前缀,轮报生成器与断言测试两处同句防漂",
        "canonical": {"path": "ops/pipeline-core/pipeline/round-report.mjs",
                      "literal": "两处读数不一致：",
                      "text": "两处读数不一致："},
        "mirrors": [
            {"path": "ops/pipeline-core/tests/round-report.test.mjs", "policy": "literal",
             "text": "两处读数不一致：",
             "fix": "round-report 测试断言的人话句须随规范文案同步(改句子时两处一起改)"},
        ],
    },
    {
        "id": "ops-retention-crosscheck-conclusion",
        "why": "#2101:两处留档读数不一致的结论子句,轮报生成器与断言测试两处同句防漂",
        "canonical": {"path": "ops/pipeline-core/pipeline/round-report.mjs",
                      "literal": "两处留档读数不一致的源有",
                      "text": "两处留档读数不一致的源有"},
        "mirrors": [
            {"path": "ops/pipeline-core/tests/round-report.test.mjs", "policy": "literal",
             "text": "两处留档读数不一致的源有",
             "fix": "round-report 测试断言的结论子句须随规范文案同步(改句子时两处一起改)"},
        ],
    },
    {
        "id": "ops-retention-crosscheck-consistent",
        "why": "#2101:两处留档读数一致行前缀,轮报生成器与断言测试两处同句防漂",
        "canonical": {"path": "ops/pipeline-core/pipeline/round-report.mjs",
                      "literal": "两处留档读数一致：",
                      "text": "两处留档读数一致："},
        "mirrors": [
            {"path": "ops/pipeline-core/tests/round-report.test.mjs", "policy": "literal",
             "text": "两处留档读数一致：",
             "fix": "round-report 测试断言的人话句须随规范文案同步(改句子时两处一起改)"},
        ],
    },
]


def _load_locale(root: Path, rel: str) -> dict[str, str]:
    return json.loads((root / rel).read_text(encoding="utf-8"))


def _lines_of(root: Path, rel: str) -> list[str] | None:
    """文件按行读;不存在返回 None(调用方转成 RED,不让 FileNotFoundError 冒成回溯)。"""
    path = root / rel
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def _contains(lines: list[str] | None, needle: str) -> bool:
    """子串在不在;review-1254 P2-5:两侧剥反斜杠再对一次,兜测试文件把
    文案里的正则元字符写成 `\\.` 的常见形态。"""
    if lines is None:
        return False
    plain = needle.replace("\\", "")
    return any(needle in line or plain in line.replace("\\", "") for line in lines)


def _doc_number(tok: str) -> int | None:
    """解析文档数词(#2013):阿拉伯、汉字(一~九十九,「十」=10)、英文词
    (one~nineteen、整十、twenty-two 复合),解析不了回 None。与
    check_source_counts 的 _num 各自独立实现(两闸不互相导入,运行入口
    可能是任意 cwd 下直接执行脚本)。"""
    tok = tok.strip()
    if tok.isdigit():
        return int(tok)
    zh_digits = {"一": 1, "二": 2, "三": 3, "四": 4, "五": 5,
                 "六": 6, "七": 7, "八": 8, "九": 9}
    if tok and all(ch in zh_digits or ch == "十" for ch in tok) and "十" in tok:
        tens_str, _, ones_str = tok.partition("十")
        tens = zh_digits.get(tens_str, 1 if tens_str == "" else None)
        ones = zh_digits.get(ones_str, 0 if ones_str == "" else None)
        if tens is not None and ones is not None and tens >= 1:
            return tens * 10 + ones
    en_ones = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
               "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
               "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14,
               "fifteen": 15, "sixteen": 16, "seventeen": 17,
               "eighteen": 18, "nineteen": 19}
    en_tens = {"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
               "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90}
    low = tok.lower().replace("\u00a0", " ")
    if low in en_ones:
        return en_ones[low]
    m = re.fullmatch(r"([a-z]+)(?:[-\s]([a-z]+))?", low)
    if m and m.group(1) in en_tens:
        tail = m.group(2)
        if tail is None:
            return en_tens[m.group(1)]
        # review-2020 P2:复合尾数只认个位 1–9(en_ones 里的 ten~nineteen 是
        # 独立数词,不接在 tens 后——「twenty-ten」这类笔误要解析不了、回 None)。
        if tail in en_ones and en_ones[tail] <= 9:
            return en_tens[m.group(1)] + en_ones[tail]
    return None


def check(root: Path, roster: list[dict[str, Any]] | None = None) -> list[str]:
    """跑一遍名单,返回人类可读的失败条目(file:line + 修法);空表 = 绿。"""
    failures: list[str] = []
    entry_numbers: dict[str, int | None] = {}  # literal_re 捕获的数字槽(#2013),成对对账用
    locales: dict[str, dict[str, str]] = {}
    for rel in {ZH_LOCALE, EN_LOCALE}:
        try:
            locales[rel] = _load_locale(root, rel)
        except (OSError, ValueError) as exc:
            failures.append(f"{rel}: locale 读不了({exc})")
            locales[rel] = {}

    def canon_text(entry: dict[str, Any], lang: str) -> str | None:
        canon = entry["canonical"]
        if canon.get("key"):
            rel = ZH_LOCALE if lang == "zh" else EN_LOCALE
            return locales[rel].get(canon["key"])
        return canon.get("text") if lang == "zh" else None

    for entry in roster or ROSTER:
        canon = entry["canonical"]
        canon_id = entry["id"]
        why = entry["why"]
        zh_text = canon_text(entry, "zh")
        if zh_text is None:
            where = canon.get("key") or canon.get("literal")
            failures.append(f"{canon['path']}: 规范文案取不到({where};名单条 {canon_id};{why})")
            continue
        # 数字槽骨架(#2013):literal_re 命中规范文件首行、捕获组为数字槽——
        # 数字值本身的真伪由 check_source_counts 派生腿管,这里只核骨架仍在、
        # 数字可解析、以及 number_same_as 成对的 zh/en 数字一致(#1450/#1576
        # 两案都是「一语改了另一语没跟」,数字是这类漂移的高发位)。先于
        # literal 存在性检查跑(否则一侧 literal 改坏会 continue 跳过、配对
        # 拿不到这侧数字,只红一侧漏掉对账)。
        skeleton = entry.get("literal_re")
        parsed: int | None = None
        if skeleton:
            pat = re.compile(skeleton)
            lines_now = _lines_of(root, canon["path"])
            # review-2020-r2 P2:_lines_of 对不存在的规范文件回 None,main() 先
            # schema 后无条件 check(),缺文件的树在这里崩 TypeError 而不是报红。
            hit = next(((i, m) for i, ln in enumerate(lines_now or [], 1)
                        for m in [pat.search(ln)] if m), None)
            if hit is None:
                failures.append(
                    f"{canon['path']}: 数字槽骨架「{skeleton}」无命中,名单条 {canon_id} 需改({why})"
                )
            else:
                # review-2020 P2:骨架无捕获组(或组未参与匹配)时 group(1) 取不到
                # ——记一条失败,不抛 AttributeError/IndexError。
                slot = hit[1].group(1) if pat.groups >= 1 else None
                if slot is None:
                    failures.append(
                        f"{canon['path']}:{hit[0]}: literal_re 无参与匹配的捕获组"
                        f"(名单条 {canon_id};{why})——骨架正则须含一个数字槽捕获组"
                    )
                parsed = _doc_number(slot) if slot is not None else None
                if parsed is None and slot is not None:
                    failures.append(
                        f"{canon['path']}:{hit[0]}: 数字槽「{slot}」解析不了"
                        f"(名单条 {canon_id};{why})"
                    )
            entry_numbers[canon_id] = parsed
        # review-2020 P1:骨架命中且数字可解析时跳过该条的 literal 存在性检查
        # ——literal 内嵌的数字由 check_source_counts 派生腿管,双语同步改数后
        # 这里不该红(否则「加源时本闸零改动」不成立)。骨架没命中或数字解析
        # 不了时照旧查 literal(名单句本身被改写仍要红,现有对账语义不退化)。
        if (canon.get("literal") and parsed is None
                and not _contains(_lines_of(root, canon["path"]), canon["literal"])):
            failures.append(
                f"{canon['path']}: 规范文本「{canon['literal']}」已不存在,名单条 {canon_id} 需改({why})"
            )
            continue
        # T3(correct 第二刀,#1254-fix P2-C):组级显式字段——规范现文案必须仍含
        # 点名短语,否则依赖它的镜像成空 check。红消息点名规范文件(原 literal
        # 分支里的规范侧对账逻辑,提到组级专管这条)。
        req = entry.get("canon_requires")
        if req and req not in zh_text:
            failures.append(
                f"{canon['path']}: 规范文案(键 {canon.get('key')})已不含点名短语"
                f"「{req}」,依赖它的镜像成空 check(名单条 {canon_id};{why})\n"
                f"  修法: {entry.get('canon_requires_fix', why)}"
            )

        for mirror in entry["mirrors"]:
            mrel = mirror["path"]
            policy = mirror["policy"]
            default_fix = f"把 {mrel} 与规范文案(名单条 {canon_id})同步:{why}"
            fix = mirror.get("fix", default_fix)
            mirror_lines = _lines_of(root, mrel)
            if mirror_lines is None:
                failures.append(
                    f"{mrel}: 镜像文件不存在(名单条 {canon_id};{why})\n  修法: 确认路径;挪走了就改名单"
                )
                continue
            if policy == "same-key":
                if mirror["key"] not in locales.get(mrel, {}):
                    failures.append(
                        f"{mrel}: 镜像键 {mirror['key']} 缺失(名单条 {canon_id};{why})\n"
                        f"  修法: en.json 补同名键(措辞可意译)"
                    )
            elif policy == "canonical-text":
                target = zh_text if mirror.get("from", "zh") == "zh" else \
                    canon_text(entry, "en")
                if not target:
                    failures.append(
                        f"{mrel}: en 规范键取不到,canonical-text(from: en)核不了"
                        f"(名单条 {canon_id};{why})\n  修法: en.json 补同名键"
                    )
                elif not _contains(mirror_lines, target):
                    failures.append(
                        f"{mrel}: 镜像里找不到现文案「{target}」——文案改了它没跟"
                        f"(名单条 {canon_id};{why})\n  修法: {fix}"
                    )
            elif policy == "canonical-each":
                zh_key = mirror.get("zh_key", canon.get("key"))
                en_key = mirror.get("en_key", canon.get("key"))
                missing: list[str] = []
                if not zh_key or zh_key not in locales[ZH_LOCALE]:
                    missing.append(f"zh 键 {zh_key} 取不到")
                elif not _contains(mirror_lines, locales[ZH_LOCALE][zh_key]):
                    missing.append(locales[ZH_LOCALE][zh_key])
                if not en_key or en_key not in locales[EN_LOCALE]:
                    missing.append(f"en 键 {en_key} 取不到")
                elif not _contains(mirror_lines, locales[EN_LOCALE][en_key]):
                    missing.append(locales[EN_LOCALE][en_key])
                if missing:
                    failures.append(
                        f"{mrel}: 断言文本集合里找不到现文案 {'/'.join(missing)}"
                        f"(名单条 {canon_id};{why})\n  修法: {fix}"
                    )
            elif policy == "literal":
                # review-1254 P1:先对账——点名短语必须仍是规范现文案的子串,
                # 规范文案删掉它 = 镜像成空 check,红并跳过文件检查。
                source = zh_text if mirror.get("from", "zh") == "zh" else \
                    canon_text(entry, "en")
                if not source or mirror["text"] not in source:
                    failures.append(
                        f"{canon['path']}: 规范文案已不含点名短语「{mirror['text']}」,"
                        f"镜像 {mrel} 成空 check(名单条 {canon_id};{why})\n  修法: {fix}"
                    )
                elif not _contains(mirror_lines, mirror["text"]):
                    failures.append(
                        f"{mrel}: 互相点名的短语「{mirror['text']}」在镜像里找不到"
                        f"(名单条 {canon_id};{why})\n  修法: {fix}"
                    )
            elif policy == "keyphrase":
                # review-1254 P2-2:≤16 字取全文(截前 8 字对短文案没有余量)。
                limit = mirror.get("chars")
                if limit is None:
                    limit = len(zh_text) if len(zh_text) <= 16 else 8
                phrase = zh_text[:limit]
                if not _contains(mirror_lines, phrase):
                    failures.append(
                        f"{mrel}: 手册转述句不含现文案关键短语「{phrase}」"
                        f"(名单条 {canon_id};{why})\n  修法: {fix}"
                    )
            elif policy == "usage-shape":
                pattern = re.compile(mirror["must_match"])
                hits = [line for line in mirror_lines if mirror["anchor"] in line]
                # T3(correct 第二刀):min_hits 最少命中数——「同一个句子两处
                # 等待串只改一处」(#1249 原样)时 anchor 仍命中、形状也合,只有
                # 数量不对;不设缺省 1(即至少命中一次)。
                floor = mirror.get("min_hits", 1)
                if len(hits) < floor:
                    failures.append(
                        f"{mrel}: anchor「{mirror['anchor']}」命中 {len(hits)} 处,"
                        f"少于要求 {floor}(名单条 {canon_id};{why})\n"
                        f"  修法: {fix}"  # 修批 P2-2(review-1271,#1274):原句写死 contrast 场景,换组级 fix
                    )
                else:
                    for i, line in enumerate(mirror_lines, 1):
                        if mirror["anchor"] in line and not pattern.search(line):
                            failures.append(
                                f"{mrel}:{i}: 调用形态不符 must_match(名单条 {canon_id};{why})\n"
                                f"  修法: {fix}"
                            )
            else:  # pragma: no cover — ROSTER schema 由单测钉死,防御分支
                failures.append(f"名单条 {canon_id}: 未知策略 {policy}")
    # 成对数字对账(#2013):number_same_as 指向的另一语条目数字必须相等。
    # 一方解析不了/骨架缺失时已在上方红过,这里只对两个都解析成功的比对。
    for entry in roster or ROSTER:
        pair_id = entry.get("number_same_as")
        if not pair_id:
            continue
        mine = entry_numbers.get(entry["id"])
        other = entry_numbers.get(pair_id)
        if mine is None or other is None:
            continue
        if mine != other:
            failures.append(
                f"名单条 {entry['id']} 与 {pair_id}: zh/en 数字不一致"
                f"({entry['id']}={mine}, {pair_id}={other})——两语句子必须一起改"
            )
    return failures


def validate_schema(root: Path | None = None,
                    roster: list[dict[str, Any]] | None = None) -> list[str]:
    """名单 schema 校验(id 唯一、字段齐、策略合法、why 带 PR 号、键/文件真实
    存在、must_match 可编译;review-1254 P2-4:吃 --root,不再只看全局)。"""
    problems: list[str] = []
    root = root or REPO_ROOT
    locales: dict[str, dict[str, str]] = {}
    for rel in {ZH_LOCALE, EN_LOCALE}:
        try:
            locales[rel] = _load_locale(root, rel)
        except (OSError, ValueError) as exc:
            problems.append(f"{rel}: locale 文件读不了({exc})")
            locales[rel] = {}
    seen_ids: set[str] = set()
    for entry in roster or ROSTER:
        eid = entry.get("id", "<缺 id>")
        if not re.search(r"#\d+", entry.get("why", "")):
            problems.append(f"名单条 {eid}: why 必须带 PR 号(#NNNN)")
        for field in ("canonical", "mirrors"):
            if field not in entry:
                problems.append(f"名单条 {eid}: 缺 {field}")
        canon = entry.get("canonical", {})
        canon_key = canon.get("key")
        canon_path = canon.get("path")
        if canon_key:
            if canon_key not in locales.get(canon_path, {}):
                problems.append(f"名单条 {eid}: 规范键 {canon_key} 在 {canon_path} 不存在")
        elif not canon.get("literal"):
            problems.append(f"名单条 {eid}: canonical 需 key 或 literal")
        req = entry.get("canon_requires")
        if req is not None:
            if not isinstance(req, str) or not req:
                problems.append(f"名单条 {eid}: canon_requires 须非空字符串")
            elif canon_key:
                zh_src = locales.get(canon_path, {}).get(canon_key)
                if zh_src is not None and req not in zh_src:
                    problems.append(
                        f"名单条 {eid}: canon_requires 点名短语「{req}」不在规范现文案里(空 check)"
                    )
        skeleton = entry.get("literal_re")
        if skeleton is not None:
            try:
                pat = re.compile(skeleton)
            except re.error as exc:
                problems.append(f"名单条 {eid}: literal_re 编译不了({exc})")
            else:
                # review-2020 P2:骨架须至少一个捕获组(数字槽),schema 就拦——
                # 否则 check() 里 group(1) 取不到,崩栈而不是报红。
                if pat.groups < 1:
                    problems.append(
                        f"名单条 {eid}: literal_re 需至少一个捕获组(数字槽)"
                    )
                lit = canon.get("literal")
                # review-2020-r2 P2:fullmatch 而非 search——骨架必须覆盖整条
                # literal(只挖掉数字槽),否则骨架窄于 literal 时没盖住的那截
                # 措辞永久失查。
                if lit and pat.fullmatch(lit) is None:
                    problems.append(
                        f"名单条 {eid}: literal_re 未完整覆盖 canonical literal(骨架窄于 literal)"
                    )
                elif not lit and canon_key:
                    zh_src = locales.get(canon_path, {}).get(canon_key)
                    if zh_src is not None and pat.search(zh_src) is None:
                        problems.append(
                            f"名单条 {eid}: literal_re 在规范现文案里无命中(空 check)"
                        )
        pair = entry.get("number_same_as")
        if pair is not None:
            all_ids = {e.get("id") for e in (roster or ROSTER)}
            if pair not in all_ids:
                problems.append(f"名单条 {eid}: number_same_as 指向不存在的条目 {pair}")
        if canon_path and not (root / canon_path).is_file():
            problems.append(f"名单条 {eid}: 规范文件 {canon_path} 不存在")
        for mirror in entry.get("mirrors", []):
            policy = mirror.get("policy")
            if policy not in POLICIES:
                problems.append(f"名单条 {eid}: 未知策略 {policy}(合法: {POLICIES})")
                continue
            mrel = mirror.get("path")
            if mrel and not (root / mrel).is_file():
                problems.append(f"名单条 {eid}: 镜像文件 {mrel} 不存在")
            if policy == "same-key" and mirror.get("key") not in locales.get(mrel, {}):
                problems.append(f"名单条 {eid}: 镜像键 {mirror.get('key')} 在 {mrel} 不存在")
            if policy == "canonical-text" and mirror.get("from") == "en" \
                    and canon_key and canon_key not in locales.get(EN_LOCALE, {}):
                problems.append(f"名单条 {eid}: en 规范键 {canon_key} 不存在")
            if policy in ("canonical-each", "same-key"):
                for kfield in ("zh_key", "en_key"):
                    key = mirror.get(kfield)
                    if key and key not in locales.get(
                            ZH_LOCALE if kfield == "zh_key" else EN_LOCALE, {}):
                        problems.append(f"名单条 {eid}: {kfield} {key} 不存在")
            if policy == "literal":
                text = mirror.get("text")
                if not text:
                    problems.append(f"名单条 {eid}: literal 镜像缺 text")
                elif canon_key:
                    src = locales.get(mirror.get("from") == "en" and EN_LOCALE
                                      or ZH_LOCALE, {}).get(canon_key)
                    if src is not None and text not in src:
                        problems.append(
                            f"名单条 {eid}: literal 点名短语「{text}」不在规范现文案里(空 check)"
                        )
            if policy == "usage-shape":
                try:
                    re.compile(mirror.get("must_match", ""))
                except re.error as exc:
                    problems.append(f"名单条 {eid}: must_match 编译不了({exc})")
                if not mirror.get("anchor"):
                    problems.append(f"名单条 {eid}: usage-shape 缺 anchor")
                floor = mirror.get("min_hits", 1)
                if not isinstance(floor, int) or isinstance(floor, bool) or floor < 1:
                    problems.append(f"名单条 {eid}: min_hits 须 ≥1 的整数")
        if eid in seen_ids:
            problems.append(f"名单条 {eid}: id 重复")
        seen_ids.add(eid)
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="文案多落点同步门(名单见 ROSTER)")
    parser.add_argument("--root", default=str(REPO_ROOT), help="仓根(缺省=脚本上级)")
    args = parser.parse_args(argv)
    root = Path(args.root)
    schema_problems = validate_schema(root)
    failures = check(root)
    for problem in schema_problems:
        print(f"RED {problem}", file=sys.stderr)
    for failure in failures:
        print(f"RED {failure}")
    if schema_problems or failures:
        print(f"check_copy_sync: {len(schema_problems) + len(failures)} 处不同步 → 红")
        return 1
    print(f"check_copy_sync: {len(ROSTER)} 组文案落点全部同步 → 绿")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
