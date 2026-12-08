// discovery-github-path.test.mjs — web_read GitHub 直读通道纯函数核单测(2026-12-08 票;
// 选型 why 见 tools/discovery.mjs githubDirectTarget 注:r.jina.ai 匿名读 github.com 被
// AbuseAlleviationError 封禁,api.github.com/raw.githubusercontent.com 直读)。零网络律:
// 只钉 githubDirectTarget(域名/路径判读)与 renderGitHubDir(contents API 应答渲染)。
import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";

const HERE = import.meta.dirname;
const CORE = path.join(HERE, "../../pipeline-core");
const DISC = await import(path.join(CORE, "tools/discovery.mjs"));

test("githubDirectTarget:仓库根/尾斜杠/blob/tree 四形派生 fetch 参数", () => {
  assert.deepEqual(
    { ...DISC.githubDirectTarget("https://github.com/ipverse/bot-ip-blocks"), },
    { kind: "readme", fetchUrl: "https://api.github.com/repos/ipverse/bot-ip-blocks/readme", accept: "application/vnd.github.raw+json", title: "ipverse/bot-ip-blocks README" },
  );
  assert.equal(DISC.githubDirectTarget("https://github.com/ipverse/bot-ip-blocks/").fetchUrl,
    "https://api.github.com/repos/ipverse/bot-ip-blocks/readme", "尾斜杠同形");
  const blob = DISC.githubDirectTarget("https://github.com/ipverse/bot-ip-blocks/blob/master/README.md");
  assert.deepEqual(
    { kind: blob.kind, fetchUrl: blob.fetchUrl, accept: blob.accept, title: blob.title },
    { kind: "file", fetchUrl: "https://raw.githubusercontent.com/ipverse/bot-ip-blocks/master/README.md", accept: "text/plain", title: "ipverse/bot-ip-blocks/README.md" },
  );
  const dir = DISC.githubDirectTarget("https://github.com/ipverse/as-ip-blocks/tree/master/lists");
  assert.deepEqual(
    { kind: dir.kind, fetchUrl: dir.fetchUrl, accept: dir.accept, title: dir.title },
    { kind: "dir", fetchUrl: "https://api.github.com/repos/ipverse/as-ip-blocks/contents/lists?ref=master", accept: "application/vnd.github+json", title: "ipverse/as-ip-blocks/lists @master" },
  );
  const dirRoot = DISC.githubDirectTarget("https://github.com/ipverse/as-ip-blocks/tree/master");
  assert.equal(dirRoot.fetchUrl, "https://api.github.com/repos/ipverse/as-ip-blocks/contents?ref=master", "tree 无 path 不带 contents 路径");
  assert.equal(dirRoot.title, "ipverse/as-ip-blocks @master");
});

test("githubDirectTarget:非 github.com 面(子域/evil/端口/凭据/组织页/blob 无路径)一律 null 照旧走 Jina", () => {
  assert.equal(DISC.githubDirectTarget("https://github.com/ipverse"), null, "组织页无 readme 拉取面");
  assert.equal(DISC.githubDirectTarget("https://gist.github.com/x/y"), null, "子域不直读");
  assert.equal(DISC.githubDirectTarget("https://raw.githubusercontent.com/o/r/m/f"), null, "raw 子域不直读");
  assert.equal(DISC.githubDirectTarget("https://github.com@evil.com/o/r"), null, "userinfo 面 hostname=evil.com(new URL 语义)");
  assert.equal(DISC.githubDirectTarget("https://github.com:8443/o/r"), null, "带端口不直读");
  assert.equal(DISC.githubDirectTarget("https://user:pass@github.com/o/r"), null, "带用户名密码不直读");
  assert.equal(DISC.githubDirectTarget("http://github.com/o/r"), null, "非 https 不直读");
  assert.equal(DISC.githubDirectTarget("https://github.com/o/r/issues/1"), null, "issues 页照旧走 Jina");
  assert.equal(DISC.githubDirectTarget("https://github.com/o/r/blob/main"), null, "blob 无文件路径不直读(拉取面不成形)");
  assert.equal(DISC.githubDirectTarget("不是 URL"), null);
});

test("renderGitHubDir:目录数组逐行列表;单文件对象解 base64;形坏 io_error 掷", () => {
  const arr = JSON.stringify([
    { name: "README.md", type: "file", size: 1234, html_url: "https://github.com/o/r/blob/main/README.md" },
    { name: "lists", type: "dir", size: 0, html_url: "https://github.com/o/r/tree/main/lists" },
  ]);
  assert.equal(DISC.renderGitHubDir(arr),
    "- README.md(file,1234 B,https://github.com/o/r/blob/main/README.md)\n- lists(dir,0 B,https://github.com/o/r/tree/main/lists)");
  const b64 = Buffer.from("# hello 你好\nworld", "utf8").toString("base64");
  assert.equal(DISC.renderGitHubDir(JSON.stringify({ name: "README.md", content: b64, encoding: "base64" })), "# hello 你好\nworld");
  // GitHub 对 1–100 MB 文件的应答是 content: "" + encoding: "none"(S-2 终审修批:
  // 旧行为解空串记 ok:true chars 0 的假空读数,改掷 io_error;判定 = encoding none 或
  // size>0 且 content 空串)。
  for (const bad of [
    { name: "big.csv", content: "", encoding: "none", size: 2097152 },
    { name: "big.csv", content: "", size: 1048577 },
  ]) {
    assert.throws(() => DISC.renderGitHubDir(JSON.stringify(bad)),
      (e) => e.code === "io_error" && /文件超过 1 MB/.test(e.message), JSON.stringify(bad));
  }
  assert.equal(DISC.renderGitHubDir(JSON.stringify({ content: "" })), "",
    "无 encoding/size 的裸空 content 不在 GitHub 1–100MB 形内,保持解空串(宁少算只掷有据形)");
  assert.throws(() => DISC.renderGitHubDir("not json"), (e) => e.code === "io_error");
  assert.throws(() => DISC.renderGitHubDir(JSON.stringify({ name: "x" })), (e) => e.code === "io_error", "无 content 对象(content null 面)不伪装空读数");
});

test("jinaTargetError:目标站 403 警告行取码;正常 Jina 正文 null;非行首不误抓", () => {
  // 403 正文从 dev/discover-search-diag/samples/sample-jina-target-403.body 抄入
  // (2026-12-08 服务器出口实拍:cinsarmy.com/list,r.jina.ai 回 200 但目标站 403)。
  const body403 = [
    "Title: 403 Forbidden",
    "",
    "URL Source: https://cinsarmy.com/list",
    "",
    "Final URL: https://cinsarmy.com/list/",
    "",
    "Warning: Target URL returned error 403: Forbidden",
    "",
    "Markdown Content:",
    "* * *",
    "",
    "nginx",
  ].join("\n");
  assert.equal(DISC.jinaTargetError(body403), 403);
  assert.equal(DISC.jinaTargetError("Title: t\n\nURL Source: https://a/\n\nMarkdown Content:\n# 正文"), null, "正常正文 null");
  assert.equal(DISC.jinaTargetError("正文里提到 Warning: Target URL returned error 403 但非行首"), null, "非行首不误抓(宁少算)");
  assert.equal(DISC.jinaTargetError(""), null);
  // 正文里引用同字面警告行(比如讲 Jina 阅读器的文章)不误抓(2026-12-08 票);
  // 同一行在元数据头里仍要抓到。
  assert.equal(
    DISC.jinaTargetError("Title: 如何用 Jina Reader\n\nMarkdown Content:\nWarning: Target URL returned error 403: Forbidden\n以上是原样引用"),
    null,
    "正文里同字面行不误抓",
  );
  assert.equal(
    DISC.jinaTargetError("Title: t\n\nWarning: Target URL returned error 502: Bad Gateway\n\nMarkdown Content:\n正文提到 502"),
    502,
    "元数据头里的警告行仍取码",
  );
});
