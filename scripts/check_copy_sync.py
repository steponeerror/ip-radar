#!/usr/bin/env python3
"""check_copy_sync.py — 文案多落点同步门(correct 技能类 2,层② CI 门)。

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
- same-key    镜像 locale(en.json)必须有同名 key(措辞允许意译,只核键在);
- canonical-text 镜像文件必须出现「现规范文案」本体(from: zh 缺省 / en)——
              contrast 自检等待串这一类:文案改了它没跟,等于等待旧文案,首轮 CI 红;
- canonical-each 镜像文件必须同时出现 zh 与 en 现文案(测试断言常写 zh|en
              双语正则,两个语种的现文案都得在文本集合里);
- keyphrase   规范文本前 N 字(缺省 8)出现在镜像文件(MANUAL 转述句不逐字,
              用关键短语;task 书原文「如截前 8 个字」);
- usage-shape 镜像文件里凡含 anchor 的行都必须命中 must_match 正则
              (truncatedLines 判例:插值处必须带 ?? 0 缺省,d978e4bec)。

名单初版只登记近 7 天出过事的组(见各条 why 注释)。名单靠手工登记,新文案
多落点没登记就漏——门只保已知的;文案整组一起改 = 各处同步更新,门照绿。
「文案是否过期/范围是否说大了」(#1247 P2-2)是判断题,归文档层,不机械化。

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

POLICIES = ("same-key", "canonical-text", "canonical-each", "literal", "keyphrase", "usage-shape")

# 名单:每条 id 唯一、why 必须带 PR 号(卫生:防「待查」混入,同
# check_source_counts 的例外须带原因)。
ROSTER: list[dict[str, Any]] = [
    # 关系段空态句:#1246(5ec1ad137)把 0 结果空态统一为「未查询到关联数据」,
    # contrast 自检等待串漏同步,7971ee34e(#1249)单独一刀修;手册转述第三处
    # (doc/MANUAL*.md:130)同样漏,review-report-1249.md:29 P2-2 点名,本 PR 补齐。
    {
        "id": "relations-none-point-here",
        "why": "#1246/#1249:空态文案统一后 contrast 等待串与手册转述各漏一刀",
        "canonical": {"path": ZH_LOCALE, "key": "result.relations.status.nonePointHere"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key",
             "key": "result.relations.status.nonePointHere"},
            {"path": "scripts/contrast_scan.py", "policy": "canonical-text", "from": "zh",
             "fix": "contrast_scan.py 两处 page.wait_for_text(\"未查询到关联数据\") 的等待串必须跟着空态文案改(#1249 首轮即此处漏)"},
            {"path": "frontend/src/components/__tests__/RelationsSection.test.tsx",
             "policy": "canonical-each",
             "fix": "RelationsSection.test.tsx 空态断言正则(zh|en 双语)须仍能匹配两个语种的现文案"},
            {"path": "doc/MANUAL.zh-CN.md", "policy": "keyphrase", "chars": 8,
             "fix": "手册转述句需改用现空态文案的关键短语(前 8 字)"},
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
             "fix": "RelationsSection.tsx 段底声明注释(#1246 定稿)须与现文案一致"},
        ],
    },
    # ops.pending.digestEmptyHint 与「一键关已恢复项」按钮互相点名:#1247 P2-2
    # digest 提示与新按钮打架;P2-3 确认句「关掉所有 active 条目」范围说大(后端
    # 实际只关 download_failure / staleness 两族)。提示文案点名按钮字面、按钮
    # 文案、测试断言三处必须在同一文本集合里。
    {
        "id": "ops-digest-close-recovered",
        "why": "#1247 P2-2/P2-3:digest 提示与 close 按钮互指、确认句范围说大",
        "canonical": {"path": ZH_LOCALE, "key": "ops.pending.digestEmptyHint"},
        "mirrors": [
            {"path": EN_LOCALE, "policy": "same-key", "key": "ops.pending.digestEmptyHint"},
            {"path": ZH_LOCALE, "policy": "literal", "text": "一键关已恢复项",
             "fix": "digestEmptyHint 点名的按钮字面必须与 ops.pending.closeRecovered.button 一致"},
            {"path": EN_LOCALE, "policy": "same-key",
             "key": "ops.pending.closeRecovered.button"},
            {"path": "frontend/src/pages/__tests__/OpsPendingSection.test.tsx",
             "policy": "canonical-each", "zh_key": "ops.pending.closeRecovered.button",
             "en_key": "ops.pending.closeRecovered.button",
             "fix": "OpsPendingSection.test.tsx 按钮断言须仍匹配两个语种的现按钮文案"},
        ],
    },
    # 400 文案:#1175 P2(65f3a5097)把 csv.Error 的 400 从「字段超长」特例改
    # 通用说法,main.py 与 test_main_routes.py 措辞同步过一轮;登记防回退特例说法。
    {
        "id": "csv-400-generic-copy",
        "why": "#1175 P2(65f3a5097):400 文案改通用说法后测试断言同步",
        "canonical": {"path": "backend/main.py",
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
]


def _load_locale(root: Path, rel: str) -> dict[str, str]:
    return json.loads((root / rel).read_text(encoding="utf-8"))


def _find_lines(root: Path, rel: str, needle: str) -> list[int]:
    """该文本在文件中出现的行号(1 起);文本不存在则空表。"""
    path = root / rel
    return [
        i
        for i, line in enumerate(
            path.read_text(encoding="utf-8", errors="replace").splitlines(), 1
        )
        if needle in line
    ]


def check(root: Path, roster: list[dict[str, Any]] | None = None) -> list[str]:
    """跑一遍名单,返回人类可读的失败条目(file:line + 修法);空表 = 绿。"""
    failures: list[str] = []
    locales: dict[str, dict[str, str]] = {}
    for rel in {ZH_LOCALE, EN_LOCALE}:
        locales[rel] = _load_locale(root, rel)

    for entry in roster or ROSTER:
        canon = entry["canonical"]
        canon_id = entry["id"]
        why = entry["why"]
        if canon.get("key") is not None:
            rel = canon["path"]
            text = locales[rel].get(canon["key"])
            if text is None:
                failures.append(f"{rel}: 键 {canon['key']} 不存在(名单条 {canon_id};{why})")
                continue
        else:
            rel, text = canon["path"], canon["text"]
            if not _find_lines(root, rel, canon["literal"]):
                failures.append(
                    f"{rel}: 规范文本「{canon['literal']}」已不存在,名单条 {canon_id} 需改({why})"
                )
                continue

        for mirror in entry["mirrors"]:
            mrel = mirror["path"]
            policy = mirror["policy"]
            default_fix = f"把 {mrel} 与规范文案(名单条 {canon_id})同步:{why}"
            fix = mirror.get("fix", default_fix)
            if policy == "same-key":
                if mirror["key"] not in locales[mrel]:
                    failures.append(
                        f"{mrel}: 镜像键 {mirror['key']} 缺失(名单条 {canon_id};{why})\n"
                        f"  修法: en.json 补同名键(措辞可意译)"
                    )
            elif policy == "canonical-text":
                target = text if mirror.get("from", "zh") == "zh" else \
                    locales[EN_LOCALE].get(mirror.get("key", canon.get("key", "")), text)
                if not _find_lines(root, mrel, target):
                    lines = _find_lines(root, rel, text)
                    at = f"{rel}:{lines[0]}" if lines else rel
                    failures.append(
                        f"{at}: 镜像 {mrel} 里找不到现文案「{target}」——文案改了它没跟"
                        f"(名单条 {canon_id};{why})\n  修法: {fix}"
                    )
            elif policy == "canonical-each":
                zh_key = mirror.get("zh_key", canon.get("key", ""))
                en_key = mirror.get("en_key", canon.get("key", ""))
                missing = [
                    t for t in (locales.get(ZH_LOCALE, {}).get(zh_key, text),
                                locales.get(EN_LOCALE, {}).get(en_key, ""))
                    if not _find_lines(root, mrel, t)
                ]
                if missing:
                    failures.append(
                        f"{mrel}: 断言文本集合里找不到现文案 {'/'.join(missing)}"
                        f"(名单条 {canon_id};{why})\n  修法: {fix}"
                    )
            elif policy == "literal":
                if not _find_lines(root, mrel, mirror["text"]):
                    lines = _find_lines(root, rel, text)
                    at = f"{rel}:{lines[0]}" if lines else rel
                    failures.append(
                        f"{at}: 镜像 {mrel} 里找不到互相点名的文本「{mirror['text']}」"
                        f"(名单条 {canon_id};{why})\n  修法: {fix}"
                    )
            elif policy == "keyphrase":
                phrase = text[: mirror.get("chars", 8)]
                if not _find_lines(root, mrel, phrase):
                    lines = _find_lines(root, rel, text)
                    at = f"{rel}:{lines[0]}" if lines else rel
                    failures.append(
                        f"{at}: 手册 {mrel} 转述句不含现文案关键短语「{phrase}」"
                        f"(名单条 {canon_id};{why})\n  修法: {fix}"
                    )
            elif policy == "usage-shape":
                path = root / mrel
                hits = [
                    (i, line)
                    for i, line in enumerate(
                        path.read_text(encoding="utf-8", errors="replace").splitlines(), 1
                    )
                    if mirror["anchor"] in line
                ]
                if not hits:
                    failures.append(
                        f"{mrel}: anchor「{mirror['anchor']}」零命中(名单条 {canon_id};{why})\n"
                        f"  修法: 确认调用点还在;挪走了就改名单"
                    )
                else:
                    pattern = re.compile(mirror["must_match"])
                    for i, line in hits:
                        if not pattern.search(line):
                            failures.append(
                                f"{mrel}:{i}: 插值调用缺缺省值形态(名单条 {canon_id};{why})\n"
                                f"  修法: {fix}"
                            )
            else:  # pragma: no cover — ROSTER schema 由单测钉死,防御分支
                failures.append(f"名单条 {canon_id}: 未知策略 {policy}")
    return failures


def validate_schema(roster: list[dict[str, Any]] | None = None) -> list[str]:
    """名单 schema 校验(id 唯一、字段齐、策略合法、why 带 PR 号、键真实存在)。"""
    problems: list[str] = []
    root = REPO_ROOT
    locales: dict[str, dict[str, str]] = {}
    for rel in {ZH_LOCALE, EN_LOCALE}:
        try:
            locales[rel] = _load_locale(root, rel)
        except FileNotFoundError:
            problems.append(f"{rel}: locale 文件读不到")
    seen_ids: set[str] = set()
    for entry in roster or ROSTER:
        eid = entry.get("id", "<缺 id>")
        if not re.search(r"#\d+", entry.get("why", "")):
            problems.append(f"名单条 {eid}: why 必须带 PR 号(#NNNN)")
        for field in ("canonical", "mirrors"):
            if field not in entry:
                problems.append(f"名单条 {eid}: 缺 {field}")
        canon = entry.get("canonical", {})
        if canon.get("key"):
            rel = canon.get("path")
            if rel not in locales or canon["key"] not in locales.get(rel, {}):
                problems.append(f"名单条 {eid}: 规范键 {canon.get('key')} 在 {rel} 不存在")
        elif not canon.get("literal"):
            problems.append(f"名单条 {eid}: canonical 需 key 或 literal")
        for mirror in entry.get("mirrors", []):
            if mirror.get("policy") not in POLICIES:
                problems.append(
                    f"名单条 {eid}: 未知策略 {mirror.get('policy')}(合法: {POLICIES})"
                )
        if eid in seen_ids:
            problems.append(f"名单条 {eid}: id 重复")
        seen_ids.add(eid)
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="文案多落点同步门(名单见 ROSTER)")
    parser.add_argument("--root", default=str(REPO_ROOT), help="仓根(缺省=脚本上级)")
    args = parser.parse_args(argv)
    schema_problems = validate_schema()
    failures = check(Path(args.root))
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
