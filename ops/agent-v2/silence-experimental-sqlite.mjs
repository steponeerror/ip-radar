// silence-experimental-sqlite.mjs — 压掉 node:sqlite 的 ExperimentalWarning(#1346)。
// 用法:必须作为进程入口 import 清单的**第一项**(薄壳 run-health.mjs / run-discover.mjs
// 即此形)。时序实锤(2026-12-18,#1346):ESM 静态 import 图在**任何用户代码求值前**就完成
// 解析与编译,node:sqlite 的实验提醒在 BuiltinModule.compileForInternalLoader(内建模块编译)
// 时发射——早于本模块求值。所以 process.on("warning") 监听与 process.emitWarning 包装对
// **静态装载**都压不住(faux 手轮与最小复现 `import 静音器; import {DatabaseSync} from
// "node:sqlite"` 双双实锤);唯一有效的是启动旗标 --disable-warning=ExperimentalWarning
// (Node ≥20.11,本仓 dev 机 v22.23.2 实测支持),而它必须在进程启动时就生效——运行中改
// NODE_OPTIONS 只影响子进程。故入口采用「薄壳先求值本模块、重面动态 import」的结构
// (见 run-health.mjs 薄壳头注),本模块两道保险:
// ① NODE_OPTIONS 追加旗标——之后 spawn 的子进程(db-lock spawnFlock 的 flock+node 再入径、
//    cron 里任何 node 子进程)经 env 继承,天生安静;
// ② process.emitWarning 包装兜底:吞「求值后才装载 node:sqlite」的动态加载径;
//    只吞 node:sqlite 那一条 ExperimentalWarning(名字+内容双判,评审 P2-7),其余警告
//    原样交还原实现,不当消音器。注意 NODE_OPTIONS 旗标范围更宽:对所有后代进程关掉
//    全部 ExperimentalWarning(cron 自 #1128 起即此范围,生产无新增暴露)——「只吞一条」
//    仅对本进程的包装兜底成立,旗标面不是。
// stdout 是信封专线,本模块零输出,只动 stderr 行为与 NODE_OPTIONS。
const FLAG = "--disable-warning=ExperimentalWarning";
if (!(process.env.NODE_OPTIONS ?? "").includes(FLAG))
  process.env.NODE_OPTIONS = `${process.env.NODE_OPTIONS ? process.env.NODE_OPTIONS + " " : ""}${FLAG}`;

const isSqliteExperimental = (warning) => {
  // #1346 评审 P2-7:先认告警类型(ExperimentalWarning 专属),再认内容——旧码只看消息,
  // 日后任何提到 node:sqlite 的 DeprecationWarning 也会被吞=静音面比声明宽;字符串告警
  // (emitWarning(str))无 name 面,按内容判(node 自产 ExperimentalWarning 走对象面)。
  if (typeof warning !== "string" && warning?.name !== "ExperimentalWarning") return false;
  const msg = typeof warning === "string" ? warning : warning?.message;
  return /SQLite is an experimental feature/i.test(String(msg ?? ""));
};
const origEmitWarning = process.emitWarning.bind(process);
process.emitWarning = (warning, ...a) => {
  if (isSqliteExperimental(warning)) return; // 静默:SQLite 还是实验封装,提醒对运营轮是噪音(#1346)
  return origEmitWarning(warning, ...a);
};
