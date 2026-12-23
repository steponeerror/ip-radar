// ops-cron-v2.test.mjs — deploy/ops-cron-v2.sh 冻结面(#364 切流件)。
// 三断言组同 cron-launchers.test.mjs 的 cron 入口律:①凭证预检跳过语义(旧
// ops-cron 409 判例直跑形:缺 auth.json=明确跳过留痕 exit 0,下窗自愈)②env 面
// 逐键白名单(#364 裁定 2026-11-20:DOCS_ROOT=ops 根父/OPS_AUTH 只读/
// PI_CODING_AGENT_DIR/OPS_EVAL_PY/OPS_DATA_DIR/LANG;unset 仅管理密钥;
// GH_TOKEN/IP_RADAR_ALERT_URLS 继承不摘=finding 出口契约员;OPS_SWEEP_DRY_RUN
// 不设=出口生产语义真开)③退出码透传(信封面 ENVELOPE.md 0/1/2/3;rc 透传形)。
// bash 面零 docker 依赖:PATH 注入 mock docker(录 argv+剥 exec 头后真执行内层
// sh -c)+ stub node(录终态 env/argv+罐装 rc)——wrapper→docker exec→内层→node
// 全链真跑,仅容器与文件系统两环替身;内层预检/agent-config 现读/export/unset
// 均行为面可断言。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const HERE = import.meta.dirname;
const REPO = path.resolve(HERE, "..", "..", "..");
const SCRIPT = path.join(REPO, "deploy", "ops-cron-v2.sh");

// 沙盒:mock bin(docker/node)+ 假 ops 树;run() 跑 wrapper 一次并收三面证据
// (wrapper stdout/stderr、docker argv 录、node 终态 env/argv 录)。
function sandbox() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ops-cron-v2-"));
  const bin = path.join(tmp, "bin");
  fs.mkdirSync(bin);
  // mock docker:录全 argv;MOCK_DOCKER_RC 非空=罐装退出码不执行内层(容器失联
  // 面);否则剥「exec <container>」头后执行余下 argv(=sh -c 内层),进程链
  // env 透传即 docker exec 继承语义的替身。
  fs.writeFileSync(path.join(bin, "docker"), `#!/bin/sh
printf '%s\\n' "$*" >> "\${MOCK_DOCKER_LOG:?}"
echo x >> "\${MOCK_DOCKER_CALLS:?}"
if [ -n "\${MOCK_DOCKER_RC:-}" ]; then exit "$MOCK_DOCKER_RC"; fi
# #1342 返工:logs 子命令替身(健康轮 internal 事件计数腿)。argv 照录;罐装:
# MOCK_DOCKER_LOGS_RC 非空=退出该码且只写 MOCK_DOCKER_LOGS_STDERR 到 stderr;
# 否则退出 0,stdout=MOCK_DOCKER_LOGS_STDOUT、stderr=MOCK_DOCKER_LOGS_STDERR(均缺省空)。
if [ "$1" = "logs" ]; then
  printf '%s\\n' "$*" >> "\${MOCK_DOCKER_LOG:?}"
  # #1362:MOCK_DOCKER_LOGS_RM_ERR=1 时按脚本 export 的路径删掉 stderr 临时文件,
  # 让 wrapper 里真 cat 读不到文件(cat 退出码非零)——诚实触发「没数成 → unknown」
  # 那条路,docker 替身语义内做,不加生产代码测试钩子。
  if [ "\${MOCK_DOCKER_LOGS_RM_ERR:-}" = "1" ] && [ -n "\${DOCKER_LOGS_ERR:-}" ]; then
    rm -f "$DOCKER_LOGS_ERR"
  fi
  if [ -n "\${MOCK_DOCKER_LOGS_RC:-}" ]; then
    printf '%s\\n' "\${MOCK_DOCKER_LOGS_STDERR:-}" >&2
    exit "$MOCK_DOCKER_LOGS_RC"
  fi
  printf '%s\\n' "\${MOCK_DOCKER_LOGS_STDOUT:-}"
  printf '%s\\n' "\${MOCK_DOCKER_LOGS_STDERR:-}" >&2
  exit 0
fi
# #994 起 wrapper 多一次 exec 跑容器内 PSL 更新检查(需外网);替身罐装输出,
# MOCK_PSL_RC 罐装失败退出码。argv 形:exec <container> sh -c <script> → $5=script(shift 2 后余 sh -c script)
case "$5" in
  *psl_update_check*)
    printf '%s\\n' "old version: 2026-12-07_19-49-44_UTC" "new version: 2026-12-16_07-47-58_UTC" "ICANN: 6953 -> 6953 (delta +0)" "PRIVATE: 3615 -> 3650 (delta +35)"
    exit "\${MOCK_PSL_RC:-0}" ;;
  # #1580 起 wrapper 成功路径尾步多一次 exec 跑 itemize 推送补喂(python3 -m
  # ipdb._ops_cron_feed);替身罐装输出/退出码(真模块行为在 pytest 面钉)。
  *_ops_cron_feed*)
    printf '%s\\n' "\${MOCK_ITEMIZE_FEED_STDOUT:-[itemize-feed] round=dry-run-mock 替身罐装输出(未喂)}"
    exit "\${MOCK_ITEMIZE_FEED_RC:-0}" ;;
esac
[ "$1" = "exec" ] || exit 64
shift 2
exec "$@"
`);
  // stub node:录内层终态 env(argv 面即内层 exec node 时的进程面)+ argv;罐装 rc。
  // #1590 P1-3:STUB_NODE_STDOUT 非空 = stdout 罐装多行(告警接线用例对账日志尾行);
  // STUB_NODE_RC_SEQ 指计数文件时按调用序从 STUB_NODE_RCS(逗号分隔)逐次取码——
  // 轮 node 与告警 node 是同一个替身,分码必用此序。
  fs.writeFileSync(path.join(bin, "node"), `#!/bin/sh
env > "\${STUB_NODE_ENV:?}"
printf '%s' "$*" > "\${STUB_NODE_ARGV:?}"
if [ -n "\${STUB_NODE_STDOUT:-}" ]; then printf '%s\n' "$STUB_NODE_STDOUT"; fi
RC="\${STUB_NODE_RC:-0}"
if [ -n "\${STUB_NODE_RC_SEQ:-}" ]; then
  n=$(cat "$STUB_NODE_RC_SEQ" 2>/dev/null || echo 0)
  n=$((n+1))
  echo "$n" > "$STUB_NODE_RC_SEQ"
  pick=$(printf '%s' "\${STUB_NODE_RCS:-}" | cut -d, -f"$n")
  [ -n "$pick" ] && RC="$pick"
fi
exit "$RC"
`);
  fs.chmodSync(path.join(bin, "docker"), 0o755);
  fs.chmodSync(path.join(bin, "node"), 0o755);
  const run = (extraEnv = {}) => {
    const log = path.join(tmp, "docker.log");
    const calls = path.join(tmp, "docker.calls");
    const nenv = path.join(tmp, "node.env");
    const nargv = path.join(tmp, "node.argv");
    for (const f of [log, calls, nenv, nargv]) fs.rmSync(f, { force: true });
    const r = spawnSync("bash", [SCRIPT], {
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${bin}:${process.env.PATH}`,
        MOCK_DOCKER_LOG: log, MOCK_DOCKER_CALLS: calls,
        STUB_NODE_ENV: nenv, STUB_NODE_ARGV: nargv,
        ...extraEnv,
      },
    });
    return {
      rc: r.status, out: `${r.stdout}${r.stderr}`,
      dockerLog: () => (fs.existsSync(log) ? fs.readFileSync(log, "utf8") : ""),
      dockerCalls: () => (fs.existsSync(calls) ? fs.readFileSync(calls, "utf8").trimEnd().split("\n") : []),
      nodeEnvFile: nenv,
      nodeArgv: () => fs.readFileSync(nargv, "utf8"),
      tmp,
    };
  };
  return { tmp, run };
}
const parseEnv = (t) => Object.fromEntries(t.trimEnd().split("\n").map((l) => {
  const i = l.indexOf("=");
  return [l.slice(0, i), l.slice(i + 1)];
}));
// 假生产 ops 树:auth.json 在位(预检过)+ agent-config 只配 health(缺 discover
// =钉「缺配置不注入」面);ROOT/APP 指沙盒与仓根(OPS_V2_* override 面)。
function seededWorld(sb) {
  const ops = path.join(sb.tmp, "ops");
  fs.mkdirSync(ops, { recursive: true });
  fs.writeFileSync(path.join(ops, "auth.json"), "{}\n");
  fs.writeFileSync(path.join(ops, "agent-config.json"), JSON.stringify({ model_health: "prov-alpha/m-health" }) + "\n");
  return { ops, env: { OPS_V2_OPS_ROOT: ops, OPS_V2_APP_ROOT: REPO } };
}

test("语法面:bash -n 通过", () => {
  const r = spawnSync("bash", ["-n", SCRIPT], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
});

test("凭证预检跳过(旧 ops-cron 409 判例直跑形):auth.json 缺位 → exit 0+跳过留痕,零轮启动", () => {
  const sb = sandbox();
  try {
    const emptyOps = path.join(sb.tmp, "empty-ops");
    fs.mkdirSync(emptyOps); // 无 auth.json
    const r = sb.run({ OPS_V2_OPS_ROOT: emptyOps, OPS_V2_APP_ROOT: REPO });
    assert.equal(r.rc, 0, r.out);
    assert.match(r.out, /ops-cron-v2: 触发 v2 生产健康轮/);
    assert.match(r.out, /生产 auth\.json 未物化,本轮跳过,下窗自愈/);
    assert.ok(!fs.existsSync(r.nodeEnvFile), "跳过=不到 node 面");
    // #1187 起 docker 恰两次;#994 起恰三次:logs 计数 + exec PSL 检查 + exec 轮;
    // #1580 起跳过窗也走成功路径尾步 = 恰四次(+ itemize 补喂;标记闸使重复窗
    // 幂等跳过,跳过窗补喂上一轮无害且不丢证据)
    assert.equal(r.dockerCalls().length, 4, "docker 恰四次(logs 计数 + exec PSL 检查 + exec 轮 + exec 补喂,#1580)");
    // #994 PSL 检查的内层脚本整段被替身换掉,这里钉它的原文:只读一条(cd + 脚本本体,
    // 不带任何参数);多出写文件/换表参数即红。
    assert.match(r.dockerLog(), /exec \S+ sh -c \n  APP=\S+\n  cd "\$APP" && python3 scripts\/psl_update_check\.py\n\nexec \S+ /, "PSL 检查 exec 内层固定只读一条");
    assert.match(r.out, /近 24h 流内 internal 事件 0 条/);
    // #994 PSL 检查步骤:输出进轮日志,失败只报不拦轮
    assert.match(r.out, /PSL 更新检查\(#994 只报\)/);
    assert.match(r.out, /new version: 2026-12-16_07-47-58_UTC/);
  } finally { fs.rmSync(sb.tmp, { recursive: true, force: true }); }
});

test("docker logs 失败面(#1342):rc=1 + stderr 一行 → 报错记 unknown,不冒充 0、不告警", () => {
  const sb = sandbox();
  try {
    const emptyOps = path.join(sb.tmp, "empty-ops");
    fs.mkdirSync(emptyOps);
    const r = sb.run({
      OPS_V2_OPS_ROOT: emptyOps, OPS_V2_APP_ROOT: REPO,
      MOCK_DOCKER_LOGS_RC: "1",
      MOCK_DOCKER_LOGS_STDERR: "Error response from daemon: no such container",
    });
    assert.equal(r.rc, 0, r.out);
    assert.match(r.out, /internal 事件计数失败\(docker logs 退出码 1:Error response from daemon: no such container\),记 unknown/);
    assert.match(r.out, /近 24h 流内 internal 事件 unknown 条/);
    assert.doesNotMatch(r.out, /异常 - /, "unknown 不是 >0,不告警");
  } finally { fs.rmSync(sb.tmp, { recursive: true, force: true }); }
});

test("docker logs rc=0 时 stderr 路也计数(#1342 返工):仅 stderr 含 internal 行 → 计数 1 + 告警行", () => {
  const sb = sandbox();
  try {
    const emptyOps = path.join(sb.tmp, "empty-ops");
    fs.mkdirSync(emptyOps);
    const r = sb.run({
      OPS_V2_OPS_ROOT: emptyOps, OPS_V2_APP_ROOT: REPO,
      MOCK_DOCKER_LOGS_STDERR: '{"level":"error","code":"internal","msg":"boom"}',
    });
    assert.equal(r.rc, 0, r.out);
    assert.match(r.out, /近 24h 流内 internal 事件 1 条/);
    assert.match(r.out, /异常 - 近 24h 流内 internal 事件 1 条/);
  } finally { fs.rmSync(sb.tmp, { recursive: true, force: true }); }
});

test("stderr 临时文件 cat 失败(#1362):并流 cat 非零 → 报错记 unknown,不冒充 0、不告警", () => {
  const sb = sandbox();
  try {
    const emptyOps = path.join(sb.tmp, "empty-ops");
    fs.mkdirSync(emptyOps);
    const r = sb.run({
      OPS_V2_OPS_ROOT: emptyOps, OPS_V2_APP_ROOT: REPO,
      MOCK_DOCKER_LOGS_RM_ERR: "1",
    });
    assert.equal(r.rc, 0, r.out);
    assert.match(r.out, /internal 事件计数失败\(并流 cat 退出码 [1-9]/);
    assert.match(r.out, /近 24h 流内 internal 事件 unknown 条/);
    assert.doesNotMatch(r.out, /异常 - /, "unknown 不是 >0,不告警");
  } finally { fs.rmSync(sb.tmp, { recursive: true, force: true }); }
});

test("PSL 更新检查失败只报不拦轮(#994):检查 exec 非零 → 打说明行,轮照常启动、退出码不变", () => {
  const sb = sandbox();
  try {
    const w = seededWorld(sb);
    const r = sb.run({ ...w.env, MOCK_PSL_RC: "1" });
    assert.equal(r.rc, 0, r.out);
    assert.match(r.out, /PSL 更新检查失败\(网络\/解析面\),只报不拦轮/);
    assert.match(r.out, /触发 v2 生产健康轮/);
    assert.ok(fs.existsSync(r.nodeEnvFile), "检查失败不拦轮,node 面照常");
  } finally { fs.rmSync(sb.tmp, { recursive: true, force: true }); }
});

test("env 面逐键白名单(#364 裁定):设生产世界键、unset 仅管理密钥、GH_TOKEN/ALERT_URLS 继承、零 OPS_SWEEP_DRY_RUN", () => {
  const sb = sandbox();
  try {
    const w = seededWorld(sb);
    const r = sb.run({ ...w.env,
      IP_RADAR_ADMIN_PASSWORD: "sekrit-admin", IP_RADAR_API_JWT_SECRET: "sekrit-jwt",
      GH_TOKEN: "ghp_testtoken", IP_RADAR_ALERT_URLS: "lark://dummy" });
    assert.equal(r.rc, 0, r.out);
    assert.match(r.out, /v2 生产健康轮/);
    const env = parseEnv(fs.readFileSync(r.nodeEnvFile, "utf8"));
    // 设:生产世界接线(v1 桥 _round_env 同源)
    assert.equal(env.DOCS_ROOT, sb.tmp, "DOCS_ROOT=ops 根的父(str(root.parent) 同律)");
    assert.equal(env.OPS_AUTH, path.join(w.ops, "auth.json"));
    assert.equal(env.PI_CODING_AGENT_DIR, w.ops, "v1 桥同键(web-search.json 路由面)");
    assert.equal(env.OPS_DATA_DIR, "/app/data");
    assert.equal(env.LANG, "C.UTF-8");
    assert.ok(env.OPS_EVAL_PY.includes("python3"), "OPS_EVAL_PY=容器 python3");
    assert.equal(env.OPS_MODEL_HEALTH, "prov-alpha/m-health", "agent-config 现读注入");
    assert.equal(env.OPS_V2_DB_LOCK_WAIT_S, "900", "#579 cron 侧等锁上限(手动面不设=当场拒)");
    assert.equal(env.OPS_HEALTH_SITE_URL, "https://ipradar.huxiao0207.dpdns.org", "#1892 API key 探针站点(cron 设缺省;不设=探针关)");
    assert.equal(env.NODE_OPTIONS, "--disable-warning=ExperimentalWarning", "#1128 node:sqlite ExperimentalWarning 降噪(#744 第 26 轮候选 7)");
    // unset:仅管理密钥(C4 判例;测试面注入后内层 unset 生效)
    assert.ok(!("IP_RADAR_ADMIN_PASSWORD" in env), "管理密钥不带进模型进程");
    assert.ok(!("IP_RADAR_API_JWT_SECRET" in env));
    // 继承不摘:finding 出口契约员(与 v1 C4 白名单 _SPAWN_ENV_EXACT 同面)
    assert.equal(env.GH_TOKEN, "ghp_testtoken");
    assert.equal(env.IP_RADAR_ALERT_URLS, "lark://dummy");
    // 不设:影子零外发栈摘除=出口生产语义真开
    assert.ok(!("OPS_SWEEP_DRY_RUN" in env), "生产不设 dry-run");
    // 缺配置不注入(agent-config 无 model_discover)
    assert.ok(!("OPS_MODEL_DISCOVER" in env));
    // 启动面:lock-proxy.mjs 薄壳(#583)→ run-health.mjs;#601 起轮号不在 cron 算,
    // 改带 --round-id-template 由薄壳锁内生成(接续生产 03xx/11xx/19xx 序列形不变)
    assert.match(r.nodeArgv(), /--max-old-space-size=256 ops\/agent-v2\/lock-proxy\.mjs --round-id-template health ops\/agent-v2\/run-health\.mjs$/);
    // #1187 起首行是 logs 计数调用,exec 形断言锚到 exec 调用行
    assert.match(r.dockerLog(), /(^|\n)exec ip-lookup-tool-ipradar-1 sh -c /, "缺省容器名");
  } finally { fs.rmSync(sb.tmp, { recursive: true, force: true }); }
});

test("容器名 override:OPS_V2_CONTAINER 透传 docker exec 首参", () => {
  const sb = sandbox();
  try {
    const w = seededWorld(sb);
    const r = sb.run({ ...w.env, OPS_V2_CONTAINER: "mock-container-xyz" });
    assert.equal(r.rc, 0, r.out);
    assert.match(r.dockerLog(), /(^|\n)exec mock-container-xyz sh -c /);
  } finally { fs.rmSync(sb.tmp, { recursive: true, force: true }); }
});

// #1590 P1-3:告警接线面(此前「bash 无测试载具」的措辞不实——本文件就是载具)。
test("轮失败告警接线(#1578/#1590):rc=1 → docker 恰四次,第四次 argv 带 round-fail-alert.mjs/退出码/日志尾行/起跑纪元", () => {
  const sb = sandbox();
  try {
    const w = seededWorld(sb);
    const r = sb.run({ ...w.env, STUB_NODE_RC: "1",
      STUB_NODE_STDOUT: "[03:34] 步 FAILED 门红\n[03:34] 中段行\n{\"ok\":false,\"error\":{\"code\":\"model_face\"}}" });
    assert.equal(r.rc, 1, r.out);
    const calls = r.dockerCalls();
    assert.equal(calls.length, 4, "docker 恰四次(logs + PSL + 轮 + 告警)");
    // docker.calls 计数文件只记「x」(次数);argv 面从 docker.log 取(docker logs 调用会追加两行,按词面锚)
    const alert = r.dockerLog().split("\n").find((l) => l.includes("round-fail-alert.mjs"));
    assert.ok(alert, "告警 exec 的 argv 在 docker.log 里");
    assert.match(alert, /round-fail-alert\.mjs/, "第四次 exec 调告警模块");
    // 内层脚本体含字面换行,docker.log 里 argv 被折成多行:告警脚本体最后一行的下一行
    // 起 = 位置参数段(_ 退出码 日志尾行 起跑纪元),告警 exec 是末次调用,纪元收日志尾。
    const seg = r.dockerLog().split("\n");
    const i = seg.findIndex((l) => l.includes("round-fail-alert.mjs"));
    assert.ok(i >= 0, "告警 exec 的 argv 在 docker.log 里");
    assert.match(seg[i + 1] ?? "", /_ 1 \[03:34\]/, "退出码作首参透传(后跟日志尾行首行)");
    assert.match(r.dockerLog(), /model_face/, "内层输出尾行喂进告警 argv");
    assert.match(r.dockerLog(), / \d{10}\n?$/, "起跑纪元秒作第三参(P2-2 stale_round 绑定)");
    assert.match(r.dockerLog(), /unset IP_RADAR_ADMIN_PASSWORD IP_RADAR_API_JWT_SECRET/, "管理密钥在告警 exec 内层也摘(P3 对齐主调用)");
    assert.match(r.out, /轮失败告警外发步骤失败.*fail-open/, "告警步 stub node 同退 1 → fail-open 注记,退出码不变");
  } finally { fs.rmSync(sb.tmp, { recursive: true, force: true }); }
});

test("告警步自身失败不反噬(#1590):轮 node rc=1、告警 node rc=7 → wrapper rc 仍是 1", () => {
  const sb = sandbox();
  try {
    const w = seededWorld(sb);
    const seq = path.join(sb.tmp, "node.seq");
    fs.rmSync(seq, { force: true });
    const r = sb.run({ ...w.env, STUB_NODE_RC_SEQ: seq, STUB_NODE_RCS: "1,7" });
    assert.equal(r.rc, 1, r.out);
    assert.match(r.out, /轮失败告警外发步骤失败/);
  } finally { fs.rmSync(sb.tmp, { recursive: true, force: true }); }
});

// #1580:成功轮尾步补喂接线(after_round 挂点只在 backend 车道,生产定时轮
// 由本尾步补喂;幂等闸 = 轮目录 itemize-alert.json 标记,在 after_round 内)。
test("成功轮 itemize 推送补喂接线(#1580):rc=0 → docker 恰四次,第四次 exec python3 -m ipdb._ops_cron_feed,内层摘管理密钥", () => {
  const sb = sandbox();
  try {
    const w = seededWorld(sb);
    const r = sb.run({ ...w.env, STUB_NODE_RC: "0" });
    assert.equal(r.rc, 0, r.out);
    const calls = r.dockerCalls();
    assert.equal(calls.length, 4, "docker 恰四次(logs + PSL + 轮 + 补喂)");
    const seg = r.dockerLog().split("\n");
    const i = seg.findIndex((l) => l.includes("_ops_cron_feed"));
    assert.ok(i >= 0, "补喂 exec 的 argv 在 docker.log 里");
    assert.match(r.out, /itemize 推送补喂\(#1580\)/);
    assert.match(r.out, /\[itemize-feed\] round=dry-run-mock 替身罐装输出/, "补喂模块 stdout 进 cron 日志(一行可读)");
    // 内层管理密钥摘除(#1590 P3 同款对齐):docker.log 里 argv 被折行,取
    // 补喂 exec 行及其前数行拼回内层脚本体再断言
    const inner = seg.slice(Math.max(0, i - 5), i + 1).join("\n");
    assert.match(inner, /exec python3 -m ipdb\._ops_cron_feed/);
    assert.match(inner, /unset IP_RADAR_ADMIN_PASSWORD IP_RADAR_API_JWT_SECRET/);
  } finally { fs.rmSync(sb.tmp, { recursive: true, force: true }); }
});

test("补喂步自身失败不反噬(#1580):轮 rc=0、补喂 exec rc=5 → wrapper rc 仍是 0 + fail-open 注记", () => {
  const sb = sandbox();
  try {
    const w = seededWorld(sb);
    const r = sb.run({ ...w.env, STUB_NODE_RC: "0", MOCK_ITEMIZE_FEED_RC: "5" });
    assert.equal(r.rc, 0, r.out);
    assert.match(r.out, /itemize 补喂步骤失败.*fail-open/);
  } finally { fs.rmSync(sb.tmp, { recursive: true, force: true }); }
});

test("成功轮零告警接线(#1590):rc=0 → docker 恰四次(logs + PSL + 轮 + #1580 补喂),告警步不存在", () => {
  const sb = sandbox();
  try {
    const w = seededWorld(sb);
    const r = sb.run({ ...w.env, STUB_NODE_RC: "0" });
    assert.equal(r.rc, 0, r.out);
    assert.equal(r.dockerCalls().length, 4, "rc=0 不进告警分支,但走 #1580 补喂尾步");
    assert.doesNotMatch(r.out, /round-fail-alert/);
  } finally { fs.rmSync(sb.tmp, { recursive: true, force: true }); }
});

test("退出码透传(ENVELOPE.md 信封面):node rc=1 → wrapper rc=1+留痕;docker exec 失联 rc=127 同透传", () => {
  const sb = sandbox();
  try {
    const w = seededWorld(sb);
    const r1 = sb.run({ ...w.env, STUB_NODE_RC: "1" });
    assert.equal(r1.rc, 1, r1.out);
    assert.match(r1.out, /v2 健康轮退出码 1\(信封语义见 ENVELOPE\.md/);
    const r2 = sb.run({ ...w.env, MOCK_DOCKER_RC: "127" }); // 容器失联面:内层不执行
    assert.equal(r2.rc, 127, r2.out);
    assert.match(r2.out, /v2 健康轮退出码 127/);
    assert.ok(!fs.existsSync(r2.nodeEnvFile), "exec 失败零 node 面");
  } finally { fs.rmSync(sb.tmp, { recursive: true, force: true }); }
});
