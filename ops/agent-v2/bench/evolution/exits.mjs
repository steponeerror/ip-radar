#!/usr/bin/env node
// exits.mjs — 自演化轮报告出口两件。
//
// ①每轮 gh 票(轮结果单+工件路径;复用 v1 ghIssueCreate 单源——ops/pipeline-core/tools.mjs
//   measurement.mjs 的 gh 面,argv 头钉 [issue,create],凭证走 gh CLI 本体);
// ②异常 lark 推送——直接转发 ops/pipeline-core/pipeline/finding-exit.mjs 的 webhookExit
//   (#1590 起导出单源,#2137 收编第三份拷贝):本文件只从 env 读地址(IP_RADAR_ALERT_URLS
//   逗号/空白分隔多 URL)与 dry-run 开关(EVOLVE_EXITS_DRY_RUN=1 或 opts.dryRun)再转发,
//   三态分类/超时/脱敏全在 webhookExit 单源。
// 出口永不败轮(finding-exit 同律):失败=记录,轮结果照常;记录全稿落轮工件
// exits.json(证据不灭失)。缺省生产真发,dry-run 面供测试/装机演练。
// 标签:轮结果单 needs... 族里取 ready-for-human(跑完待人裁——票面「跑完出报告待人裁」,
// 冠军并 master 是人裁位)。
import { execFile as execFileCb } from "node:child_process";
import { promisify } from "node:util";
import { ghIssueCreate } from "../../../pipeline-core/tools.mjs";
import { webhookExit } from "../../../pipeline-core/pipeline/finding-exit.mjs";

const execFileP = promisify(execFileCb);

// 异常 lark 推送(webhookExit 转发;永不抛)。三态 + 失败分类同 finding-exit webhookExit:
// 未配置→skip;ENOENT→channel_missing;超时→transient;其余→webhook_failed。
export async function pushAnomalyLark({ title, body, env = process.env, dryRun, exec = execFileP }) {
  const urls = String(env.IP_RADAR_ALERT_URLS ?? "").split(/,\s*|\s+/).filter(Boolean);
  const isDry = dryRun ?? String(env.EVOLVE_EXITS_DRY_RUN ?? "") === "1";
  return webhookExit({ title, body: String(body), urls, dryRun: isDry, exec });
}

// 每轮 gh 票(轮结果单;dry-run 面 cmd 留痕零外发)。
export async function openRoundIssue({ title, body, labels = ["ready-for-human"], dryRun, exec }) {
  const isDry = dryRun ?? String(process.env.EVOLVE_EXITS_DRY_RUN ?? "") === "1";
  const r = await ghIssueCreate({ title, body, labels }, { dryRun: isDry, exec });
  return r.ok
    ? { status: isDry ? "dry_run" : "created", labels, cmd_head: r.cmd.slice(0, 200), ...(r.issue_url ? { issue_url: r.issue_url } : {}) }
    : { status: "failed", labels, code: r.error.code, reason: String(r.error.reason).slice(0, 200) };
}
