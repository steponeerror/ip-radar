// tools/measurement.mjs — 测量类工具(硬门数字唯一生产线;铁律③:测量工具恒带
// trace{cmd,rc,artifact})。health_snapshot/fetch_url/gh_search/exclusive_probe/
// matrix_scan_summary = MEASUREMENT_TOOLS 闭集(evidence 语义门只认这五个的结构化
// 返回;闭集常量在 registry.mjs 单源)。CLI 单源(matrixScanCli/anchorSweepCli)与
// 工件序列化(matrixArtifactText)供管线面共用(#163/#182 位等价)。
import path from "node:path";
import { B, DATA_DIR, EVAL_PY, ROOT, execFileP } from "./shared.mjs"; // #559 票 C:ToolHost 工具方法面删除后仅 CLI 单源面存活
import { envelope, classifyChannelError } from "./envelope.mjs";

// ── matrix 扫描 CLI 单源(P1,#163)───────────────────────────────────────────
// tools.mjs health_snapshot(matrix 腿)与 pipeline/steps.mjs PROBE 共用同一调用路径:
// 位等价=同 EVAL_PY 命令+同解析+同工件序列化(matrixArtifactText);legacy 侧零行为改动
// (runMatrixScan 只剩三分支收编的薄包装)。返回分支:
//   {ok:true, d, rc, cmd}               读数(rc 0/1/2/3 都是读数,round.sh T3 判例;3=空扫,#1497/#1554)
//   {ok:false, env, cmd, trace:null}     stdout 带 error 键的失败信封(无 trace,同原语义)
//   {ok:false, env, cmd, trace:{cmd,rc}} 裸失败信封(带 trace)
export async function matrixScanCli() {
  const cmd = `cd backend && IP_RADAR_DATA_DIR=${DATA_DIR} ${EVAL_PY} -m ipdb._eval --matrix-scan --json --assets-dir ${DATA_DIR}/eval/assets`;
  try {
    const { stdout } = await execFileP(EVAL_PY,
      ["-m", "ipdb._eval", "--matrix-scan", "--json", "--assets-dir", `${DATA_DIR}/eval/assets`],
      { cwd: path.join(ROOT, "backend"), env: { ...process.env, IP_RADAR_DATA_DIR: DATA_DIR },
        timeout: B.matrixTimeoutMs, maxBuffer: 32 * 1024 * 1024 });
    const d = JSON.parse(stdout);
    if (d.error) return { ok: false, env: envelope(d.error.code ?? "matrix_failed", d.error.message ?? ""), cmd, trace: null };
    return { ok: true, d, rc: 0, cmd };
  } catch (e) {
    // rc 0/1/2/3 = 读数(干净/pending/violation/空扫,round.sh T3 判例 + #1497 空扫退 3);execFile 对非零退出 reject,
    // 但 stdout 携带带 exit_code 的有效 JSON 时仍是读数不是故障
    try {
      const d = JSON.parse(String(e.stdout ?? ""));
      if (typeof d.exit_code === "number") return { ok: true, d, rc: e.code ?? 0, cmd };
      if (d.error) return { ok: false, env: envelope(d.error.code ?? "matrix_failed", d.error.message ?? ""), cmd, trace: null };
    } catch { /* 裸失败走信封 */ }
    return { ok: false, env: envelope("matrix_failed", String(e.stderr ?? e.message ?? "").slice(0, 300)), cmd, trace: { cmd, rc: e.code ?? 1 } };
  }
}
export const matrixArtifactText = (d) => JSON.stringify(d, null, 1); // matrix 工件序列化单源:legacy <ts>-matrix-scan.json 与管线 01-probe-matrix.json 逐字节同文(#163 位等价)
// ── ops 轮锚巡检 CLI 单源(票 #182;matrixScanCli 同型先例)──────────────
// 面向 python -m ipdb._eval --anchor-sweep --json(求值核=ipdb/_eval/anchors.py
// anchor_sweep;OPS_EVAL_PY/OPS_DATA_DIR 桥=backend _round_env 注入,容器内
// 解释器与数据面=后端查询进程同一套——读数即生产读数,零认证零网络)。
// 返回分支同 matrixScanCli 三形:
//   {ok:true, d, rc:0, cmd}               读数(锚 finding 在场仍 rc 0=读数非故障,
//                                           不持门语义在 CLI 面)
//   {ok:false, env, cmd, trace:null}      stdout 带 error 键的失败信封(load_db 等)
//   {ok:false, env, cmd, trace:{cmd,rc}}  裸失败(通道四码兼容:ENOENT/超时/限流/
//                                           鉴权族过 classifyChannelError 四码;
//                                           gh_error/rg_infra 兑底码是 gh/rg 专属
//                                           不复用于 python 面,兑底归 infra)
export async function anchorSweepCli({ evalPy = EVAL_PY, dataDir = DATA_DIR, timeoutMs = B.anchorSweepTimeoutMs } = {}) {
  const cmd = `cd backend && IP_RADAR_DATA_DIR=${dataDir} ${evalPy} -m ipdb._eval --anchor-sweep --json`;
  try {
    const { stdout } = await execFileP(evalPy,
      ["-m", "ipdb._eval", "--anchor-sweep", "--json"],
      { cwd: path.join(ROOT, "backend"), env: { ...process.env, IP_RADAR_DATA_DIR: dataDir },
        timeout: timeoutMs, maxBuffer: 32 * 1024 * 1024 });
    const d = JSON.parse(stdout);
    if (d.error) return { ok: false, env: envelope(d.error.code ?? "anchor_sweep_failed", d.error.message ?? ""), cmd, trace: null };
    return { ok: true, d, rc: 0, cmd };
  } catch (e) {
    try {
      const d = JSON.parse(String(e.stdout ?? ""));
      if (d.error) return { ok: false, env: envelope(d.error.code ?? "anchor_sweep_failed", d.error.message ?? ""), cmd, trace: null };
    } catch { /* 裸失败走信封 */ }
    const c = classifyChannelError(e, "python");
    if (["channel_missing", "channel_auth", "quota", "transient"].includes(c.code))
      return { ok: false, env: envelope(c.code, c.reason), cmd, trace: { cmd, rc: c.rc } };
    return { ok: false, env: envelope("infra", String(e.stderr ?? e.message ?? "").slice(0, 300)), cmd, trace: { cmd, rc: c.rc } };
  }
}
// ── 源分类只读 CLI 单源(票 #1487;anchorSweepCli 同型先例)──────────────
// 面向 backend/ipdb/_source_categories.py(纯导入列出 源名→分类,不实例化
// 源、不读数据目录、不联网;分类表不得在 JS/清单手抄,2026-12-19 所有者裁)。
// 与 anchorSweepCli 同一套 OPS_EVAL_PY 桥,现有单测的 stub 桩方式照旧可用。
// 永不抛:失败返 {ok:false}(ITEMIZE 降级全 other + 一行 warning,健康轮不因
// 分类命令失败而失败——#1487 裁决原文「命令失败或输出为空:全部按 other」)。
export const SOURCE_CATEGORIES_SCRIPT = path.join(ROOT, "backend", "ipdb", "_source_categories.py");
export async function sourceCategoriesCli({ evalPy = EVAL_PY, timeoutMs = 120_000 } = {}) {
  const cmd = `${evalPy} ${SOURCE_CATEGORIES_SCRIPT}`;
  try {
    const { stdout } = await execFileP(evalPy, [SOURCE_CATEGORIES_SCRIPT],
      { cwd: path.join(ROOT, "backend"), env: process.env, timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 });
    const map = new Map();
    for (const line of stdout.split("\n")) {
      const s = line.trim();
      if (!s) continue;
      const i = s.indexOf("\t");
      if (i > 0) map.set(s.slice(0, i), s.slice(i + 1));
    }
    if (map.size === 0) return { ok: false, map, cmd, err: "empty output" };
    return { ok: true, map, rc: 0, cmd };
  } catch (e) {
    return { ok: false, map: new Map(), cmd, err: String(e.stderr ?? e.message ?? "").slice(0, 300) };
  }
}
// ghIssueCreate——开 gh issue(出口只写不动作两写口之一;失败永不抛,分类信封同 gh_search 四码)。
// #479 乙:同起点审计定时腿 CLI 单源(scripts/audit_same_start.py 全量模式;零模型零网络,
// 数据目录只读——脚本内置 spy+POOL_CHILD+投影 no-op 三重只读保证,读数即生产读数)。nice -n 10
// (后台定时活,不抢查询进程池);--skip-large:超阈降级 SKIP 只落日志不开票(判断面在出口,
// 本 CLI 只测量)。rc 0=盘点完成;rc 1=「审不了」数据面档(定时腿 --skip-large 后超阈降级不计、全量模式缺
// 文件 SKIPPED 不计——故 rc1 定时腿不该出现,出现=意外,仍算读数交出口开票);
// rc 2=rebuild 抛错/配置错(审计面半死,同读数交出口开票)。返回:
//   {ok:true, rc, stdout, cmd}  读数(rc 0/1/2 都是读数,round.sh T3 判例)
//   {ok:false, env, cmd, trace} 超时/spawn 死(审计面死,步降级旁路)
// #712:审计脚本路径单源常量(sameStartAuditCli 的路径约定可断言:仓库根下
// scripts/audit_same_start.py,容器内 ROOT=/app → /app/scripts/audit_same_start.py;
// ops/agent-v2/tests/same-start-audit-image.test.mjs 钉 existsSync + Dockerfile COPY 行,
// CI docker job 钉镜像内存在性——三层防这个约定再漂)。
export const SAME_START_AUDIT_SCRIPT = path.join(ROOT, "scripts", "audit_same_start.py");
export async function sameStartAuditCli({ evalPy = EVAL_PY, dataDir = DATA_DIR, timeoutMs = B.sameStartAuditTimeoutMs, maxRawBytes = 1 << 30 } = {}) {
  const args = ["nice", "-n", "10", evalPy, SAME_START_AUDIT_SCRIPT,
    "--data", dataDir, "--max-raw-bytes", String(maxRawBytes), "--skip-large"];
  const cmd = args.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(" ");
  try {
    const { stdout } = await execFileP(args[0], args.slice(1),
      { cwd: ROOT, timeout: timeoutMs, maxBuffer: 32 * 1024 * 1024 });
    return { ok: true, rc: 0, stdout, cmd };
  } catch (e) {
    const rc = typeof e.code === "number" ? e.code : -1;
    if (rc === 1 || rc === 2) return { ok: true, rc, stdout: String(e.stdout ?? ""), cmd }; // 逐源读数(审计面活,ERROR 行交出口分票)
    // #1330:超时与 spawn 败分话。execFile 到帽杀进程时 e.killed=true、e.code 不是数字
    // (旧代码 rc=-1 与 spawn 败难分);e.stderr 是空串时 `??` 不回退,信封 reason 曾冒号后空
    // (12-17 轮落件实形),改 || 回退到 e.message。stderr 取尾 200 字并折叠空白(Python
    // traceback 的报错行在尾部),e.message 回退分支取头(那是命令行,尾部只有参数);
    // 进信封→步侧原样落 08b 工件(stderr 落盘)。取 classifyChannelError 信号面判据的子集,
    // 去掉 signal === "SIGTERM" 一项,因为外部 SIGTERM 死不是到帽;仅到帽杀/ETIMEDOUT 算超时,
    // 其余带信号的死(如 OOM killer 的 SIGKILL)单独一句,不冒充超时(评审 P2-3)。
    // maxBuffer 撑爆是 killed=true 但非到帽的形态(探针实测:code="ERR_CHILD_PROCESS_STDIO_MAXBUFFER",
    // killed/signal 未定义),单独分话,不算超时(二审 P2-2)。
    const maxBufferHit = e.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER";
    const timedOut = !maxBufferHit && (e.killed === true || e.code === "ETIMEDOUT");
    const stderrTail = String(e.stderr ?? "").trim().replace(/\s+/g, " ").slice(-200);
    const tail = stderrTail || String(e.message ?? "").slice(0, 200);
    const reason = maxBufferHit
      ? `审计子进程输出超 maxBuffer 被杀(stdout/stderr 超 32 MiB;非到帽杀,#1330):${tail}`
      : timedOut
      ? `审计子进程超时被杀(signal=${e.signal ?? "未知"},帽 ${timeoutMs} 毫秒,#1330):${tail}`
      : e.signal != null
        ? `审计子进程被信号杀死(signal=${e.signal};非到帽杀,疑内存或外部杀,#1330):${tail}`
        : `审计面死(spawn 败,rc=${rc}):${tail}`;
    return { ok: false, env: envelope("same_start_audit_timeout", reason), cmd, trace: { cmd, rc } };
  }
}

// dryRun=只记将发命令零 spawn(OPS_SWEEP_DRY_RUN 面的执行侧;测试恒 dry-run)。
// repo=仓址定向(#348 修法 A:生产容器 /app/.git 是无 remote 的运行时快照仓,gh 从 cwd remote
// 推目标仓必败 no git remotes found;调用方 finding-exit.mjs 从 env.OPS_GH_REPO 透传,owner/repo
// 与 https URL 形 gh 都收)。追加形在 argv 尾部——头两元素仍钉 [issue,create](GH_WRITE_SUBCOMMANDS
// 允许形不破),未传时 argv 字节级不变=本地开发零变化。
// 返回:{ok,dry_run,cmd,issue_url(真发成功=gh stdout 末行 URL;否则 null),error?:{code,reason}}。
export async function ghIssueCreate({ title, body, labels = ["needs-triage"] } = {}, { dryRun = false, exec = execFileP, timeoutMs = B.ghTimeoutMs, repo = "" } = {}) {
  const argv = ["issue", "create", "--title", String(title ?? ""), "--body", String(body ?? ""),
    ...labels.flatMap((l) => ["--label", String(l)]),
    ...(repo ? ["--repo", String(repo)] : [])];
  const cmd = `gh ${argv.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(" ")}`;
  if (dryRun) return { ok: true, dry_run: true, cmd, issue_url: null };
  try {
    const { stdout } = await exec("gh", argv, { timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 });
    return { ok: true, dry_run: false, cmd, issue_url: String(stdout ?? "").trim().split("\n").pop() || null };
  } catch (e) {
    const cls = classifyChannelError(e, "gh");
    let reason = cls.reason.slice(0, 300);
    // #348:未定向且 gh 报 no git remotes found = 快照仓推不出目标仓的已知败因 → 运维提示显式定向
    // (其他败因 reason 字节级不变;已定向理论不可达此报文,不带提示)
    if (!repo && /no git remotes found/i.test(String(e?.stderr ?? e?.message ?? "")))
      reason += "——#348 提示:设 OPS_GH_REPO=<owner/repo> 显式定向(容器快照仓无 remote)";
    return { ok: false, dry_run: false, cmd, issue_url: null, error: { code: cls.code, reason } };
  }
}
// 全量票清单(#958 修批 P1-1/P1-2/P2-4,评审改法 b;取代旧 ghIssueFindOpen 的 --search 面):
// gh issue list --state all --limit 500 --json number,title,url,state,一次调用;重开防护不
// 依赖 --search(中文标题分词/索引滞后未对真仓证伪 → 空命中=ok:true 照开不留痕;slug 碰撞
// 假命中=静默不开),客户端按标题前缀精确匹配;--state all 含已关票(所有者关过的候选不
// 每天重开:「测量建言,人裁终局」——命中已关由调用方记 exists_closed 留痕不开)。repo 参数
// 同 ghIssueCreate(#348 同律)。永不抛:gh 败/JSON 坏 = {ok:false, reason}——决策面在调用方
// (enqueue 自动开票面:宁开不漏,列表失败照开留痕,同 same-start-exit 律)。
export async function ghIssueListTitles({} = {}, { exec = execFileP, timeoutMs = B.ghTimeoutMs, repo = "" } = {}) {
  const argv = ["issue", "list", "--state", "all", "--limit", "500", "--json", "number,title,url,state",
    ...(repo ? ["--repo", String(repo)] : [])];
  try {
    const { stdout } = await exec("gh", argv, { timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 });
    const arr = JSON.parse(String(stdout ?? "[]"));
    // #1522 回修 P1:--limit 500 单次调用无分页,回满 500 条即视为截断(真实工单数已超 500,
    // 见 docs/reports/2026-12-18-scratchpad-sweep/sweep.md);调用方据此告警,不静默当全量。
    // 分页真修(--paginate 全量清单)连带 #958 另开票。
    return { ok: true, issues: Array.isArray(arr) ? arr : [], ...(Array.isArray(arr) && arr.length >= 500 ? { truncated: true } : {}) };
  } catch (e) {
    return { ok: false, reason: String(e?.stderr ?? e?.message ?? "").slice(0, 200) };
  }
}
export function countFeedKeys(text) { // probe 键量:IPv4 去重(exclusive.py _IP_RE 同口径的 v4 面)
  return new Set(text.match(/(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?/g)?.map((t) => t.split("/")[0]) ?? []).size;
}
