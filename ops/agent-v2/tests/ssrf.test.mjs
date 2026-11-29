// ssrf.test.mjs — tools/shared.mjs SSRF 三面单元(#607 票 A 迁移:原面无独立单测,
// 只靠 D1 逐跳复检的网络集成面覆盖)。①checkPrivateIp 全私网段闭集(v4 段表+v6 面+
// ::ffff: 映射剥离);②guardHop 两拒一过(非 http(s)=bad_url/IP 字面量私网=ssrf/
// localhost 域名经 dns.lookup 命中环回=ssrf——本地解析,零外网依赖);③pinnedLookup
// (验证地址集钉死 callback 形,v4/v6 family 判定)。
import test from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns";
import net from "node:net";
import path from "node:path";
import { promisify } from "node:util";

const HERE = import.meta.dirname;
const { checkPrivateIp, guardHop, pinnedLookup } =
  await import(path.join(HERE, "../../pipeline-core/tools/shared.mjs"));

test("checkPrivateIp:v4 私网段闭集逐段红,公网绿", () => {
  const priv = ["10.255.1.2", "0.0.0.0", "100.64.0.1", "100.127.255.255", "127.0.0.1", "169.254.1.1",
    "172.16.0.1", "172.31.255.254", "192.168.1.1", "198.18.0.1", "198.19.255.255", "224.0.0.1", "240.0.0.1", "255.255.255.255"];
  for (const ip of priv) assert.equal(checkPrivateIp(ip), true, `${ip} 应判私网`);
  // 段边界内侧绿(段表钉边界:172.32.0.0/12 外、198.20.0.0/15 外、100.128.0.0 外)
  const pub = ["172.32.0.1", "198.20.0.1", "100.128.0.1", "8.8.8.8", "1.1.1.1", "203.0.113.9"];
  for (const ip of pub) assert.equal(checkPrivateIp(ip), false, `${ip} 应判公网`);
});

test("checkPrivateIp:v6 面(::/环回/ULA/链路本地/组播)+ ::ffff: 映射剥壳", () => {
  for (const ip of ["::", "::1", "fc00::1", "fd12:3456::1", "fe80::1", "ff02::1"])
    assert.equal(checkPrivateIp(ip), true, `${ip} 应判私网`);
  for (const ip of ["2606:4700:4700::1111", "2001:4860:4860::8888"])
    assert.equal(checkPrivateIp(ip), false, `${ip} 应判公网`);
  assert.equal(checkPrivateIp("::ffff:127.0.0.1"), true, "v4 映射地址剥壳后按 v4 判(环回)");
  assert.equal(checkPrivateIp("::ffff:8.8.8.8"), false, "v4 映射公网绿");
  assert.equal(checkPrivateIp("::FFFF:10.0.0.1"), true, "大小写不敏感剥壳");
});

test("guardHop:非 http(s)=bad_url;IP 字面量私网=SsrfError code ssrf;公网字面量返回已验地址集(空数组)", async () => {
  await assert.rejects(guardHop("ftp://example.com/x"), (e) => e.code === "bad_url" && /仅许 http\(s\)/.test(e.message));
  await assert.rejects(guardHop("http://127.0.0.1:8080/admin"), (e) => e.code === "ssrf" && /127\.0\.0\.1/.test(e.message));
  await assert.rejects(guardHop("http://[::1]/"), (e) => e.code === "ssrf", "v6 环回字面量");
  await assert.rejects(guardHop("http://169.254.169.254/latest/meta-data"), (e) => e.code === "ssrf", "云元数据端点(链路本地)");
  const safe = await guardHop("https://8.8.8.8/dns-query");
  assert.deepEqual(safe, [], "IP 字面量已验返回空数组(net.connect 直连即已验地址)");
});

test("guardHop:域名走 dns.lookup 逐地址过门(localhost→环回=ssrf)", async () => {
  const addrs = await promisify(dns.lookup)("localhost", { all: true }).catch(() => null);
  assert.ok(addrs && addrs.length > 0, "本机 localhost 可解析(前置自检;真无 hosts 则跳语义)");
  await assert.rejects(guardHop("http://localhost/x"), (e) => e.code === "ssrf" && /localhost→/.test(e.message), "域名命中环回,报文带 host→addr 追溯");
  await assert.rejects(guardHop("http://no-such-host-v2qlock.invalid/x"), (e) => e.code === "network" && /DNS 解析失败/.test(e.message));
});

test("pinnedLookup:只吐已验地址集,family 按 v4/v6 判定(堵 TTL-0 重绑定双解析)", () => {
  const cbAddrs = [];
  const lookup = pinnedLookup(["9.9.9.9", "2620:fe::fe"]);
  lookup("evil.example.com", {}, (err, addrs) => {
    assert.equal(err, null);
    cbAddrs.push(...addrs);
  });
  assert.deepEqual(cbAddrs, [
    { address: "9.9.9.9", family: 4 },
    { address: "2620:fe::fe", family: 6 },
  ]);
  assert.ok(net.isIP("9.9.9.9"), "自检:输入确为合法 IP 集");
});

// checkReadablePath(tools/registry.mjs;设计稿 §2.2 t4:303 迁移——安全规矩丢了最疼):
// 白名单=仓根+docs 根 realpath;DENY_SEG(.git/.venv/node_modules/backend/data);DENY_NAME(.env/密钥模式)
test("checkReadablePath:白名单外=路径越界;禁读段/疑似密钥=点名词面拒;白名单内返回 realpath", async () => {
  const { checkReadablePath } = await import(path.join(HERE, "../../pipeline-core/tools/registry.mjs"));
  // 越界:仓根+docs 外的绝对路径(白名单两根都判)
  await assert.rejects(async () => checkReadablePath("/etc/passwd"), /路径越界/);
  await assert.rejects(async () => checkReadablePath("/home/other-project/file.txt"), /路径越界/);
  // 禁读段(仓内):node_modules/.venv/.git/backend/data
  const nm = path.join(process.cwd(), "node_modules", "x", "y.js");
  await assert.rejects(async () => checkReadablePath(nm), /路径禁读/);
  // 疑似密钥(仓内合法目录):.env/.pem/.key/credentials 词面
  const rootGuess = path.resolve(process.cwd(), "..");
  for (const name of [".env", ".env.local", "server.pem", "id.key", "secret.txt"])
    await assert.rejects(async () => checkReadablePath(path.join(rootGuess, name)), /疑似密钥|越界/, name);
  // 白名单内:测试文件自身(仓内真实文件)可读,返回 realpath
  const okReal = checkReadablePath(path.resolve(process.cwd(), "package.json"));
  assert.ok(path.isAbsolute(okReal));
});
