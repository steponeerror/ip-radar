// OpsPackagesSection.test.tsx — 档案页改造第 1 步(brief §A/§B/§C)。
// 列表 = 结构化筛选(类型/状态闭集 chips)+ 按月分组 + 状态点行(整行真路由链接);
// 详情 = OpsReportView(内容真源 report-content-spec.md,门点开四块 = spec
// §2.1/§3.1 对照表)。夹具 = 生产 ops 树真实报告(src/__fixtures__/ops-reports/,
// 见该目录 README)。只读面零写路径(票 #156 行为保留);空态给下一步(B3)。
import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, fireEvent, waitFor } from "@testing-library/react";
import OpsPackagesSection from "../OpsPackagesSection";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { listOpsPackages, readOpsPackage, readOpsPrecedent, postOpsRuling } from "../../api";
import { readFileSync } from "node:fs";
import { join } from "node:path";

vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    listOpsPackages: vi.fn(),
    readOpsPackage: vi.fn(),
    readOpsPrecedent: vi.fn(),
    postOpsRuling: vi.fn(),
  };
});

const FIX = join(import.meta.dirname ?? "__dirname", "../../__fixtures__/ops-reports");
// 新格式(spec 段序)/ 旧格式(五节)/ 早期包(无节,降级 MarkdownDoc)
const NEW_HEALTH = readFileSync(join(FIX, "2026-12-05-1900-health.md"), "utf8");
const NEW_DISCOVER = readFileSync(join(FIX, "2026-12-05-0500-discover.md"), "utf8");
const LEGACY = readFileSync(join(FIX, "2026-11-22-health-1125.md"), "utf8");
const EARLY_TEXT = "# 裁决包\n\n无门节的旧包全文\n";

const PRECEDENT_TEXT = "# 判例:blocklist-de-legit\n\nid: 2026-10-18-blocklist-de-legit\n";
// 新格式正文里塞一条判例引用(呈现层 inline 链接的唯一入口;文件本身无 .md 引用)
const NEW_HEALTH_WITH_REF = NEW_HEALTH.replace(
  "## 成本",
  "- 详见判例 2026-10-18-blocklist-de-legit.md\n\n## 成本",
);

const QUIET_HEADLINE = "健康轮 12-05 19:00 — 不用管。这轮没有需要你看的新事。";
const SIGNAL_HEADLINE = "发现轮 12-05 05:00 — 要你裁。这轮找到 3 个值得加的数据源,已写进候选清单等你点头。";

const PKGS = [
  { name: "2026-12-05-1900-health.md", size: 8192, modified: "2026-12-05T19:00:00+00:00", headline: QUIET_HEADLINE },
  { name: "2026-12-05-0500-discover.md", size: 6144, modified: "2026-12-05T05:00:00+00:00", headline: SIGNAL_HEADLINE },
  { name: "2026-11-22-health-1125.md", size: 5120, modified: "2026-11-22T11:25:00+00:00" },
  { name: "2026-10-20-discover-1030.md", size: 4096, modified: "2026-10-20T10:30:00+00:00" },
];

function renderSection(props: Partial<Parameters<typeof OpsPackagesSection>[0]> = {}) {
  const onDetailChange = vi.fn();
  const utils = renderWithI18n(
    <OpsPackagesSection
      onUnauthorized={vi.fn()}
      roundTick={0}
      detailName={props.detailName ?? null}
      onDetailChange={onDetailChange}
      onGoRounds={props.onGoRounds ?? vi.fn()}
    />,
  );
  return { ...utils, onDetailChange };
}

beforeEach(() => {
  // #304-⑦:clear 只清调用史不剥实现,换 reset;夹具在下方补播,行为不变
  vi.resetAllMocks();
  vi.mocked(listOpsPackages).mockResolvedValue(PKGS);
  vi.mocked(readOpsPackage).mockResolvedValue(NEW_HEALTH);
});

// ── 列表态:计数 / 月分组 / 状态点行 / 行元数据(brief §A.1;票 #149 计数纪律)──

describe("OpsPackagesSection — 列表(筛选 + 月分组 + 状态点行)", () => {
  it("节头计数如实;月分组组头计数;行 = 状态词 + 钟面 + 轮型 + 相对时间(title=ISO+大小)", async () => {
    renderSection();
    expect(await screen.findByRole("heading", { name: "Reports (4)" })).toBeTruthy();
    // 月分组:en 词条 "{y}-{m}" → 2026-12 / 2026-10;组头计数如实(G-05)
    expect(screen.getByRole("button", { name: /2026-12/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: /2026-11/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: /2026-10/ })).toBeTruthy();
    // 状态点行:状态带文字(D-14)——#961 修批第 2 条三档:不用管/要你裁;旧格式包 = Legacy
    // (筛选 chips 同词,行内各至少一条 → getAllByText)
    expect(screen.getAllByText("No action").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Your call").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Legacy").length).toBeGreaterThanOrEqual(1);
    // 行元数据:相对时间 title = ISO 原文 + 大小(G-04 证据不灭失)
    // 第三月组缺省收起(P1-1)→ 先点开再断言行
    fireEvent.click(screen.getByRole("button", { name: /2026-10/ }));
    const timed = screen.getByTitle("2026-10-20T10:30:00+00:00 · 4.0 KB");
    expect(timed.textContent ?? "").toMatch(/ago$|^just now/);
    // 旧名双认:钟面 10-20 10:30(名字派生),轮型 = Discover round
    expect(screen.getByText(/10-20 10:30/)).toBeTruthy();
    expect(screen.getByText("Discover round")).toBeTruthy();
  });

  it("结构化筛选:状态 chips 闭集过滤(#961 第 2 条:全部/不用管/看一眼/要你裁/失败);组合无匹配 → 「没有报告」+ 清筛选(B3)", async () => {
    renderSection();
    await screen.findByRole("link", { name: /12-05 19:00/ });
    // 五档闭集 chips 在场(全部缺省选中)
    expect(screen.getAllByRole("button", { name: "All" }).length).toBe(2); // 类型组 + 状态组各一枚「全部」
    expect(screen.getByRole("button", { name: "No action" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Take a look" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Your call" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Failed" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Your call" }));
    expect(screen.queryByRole("link", { name: /12-05 19:00/ })).toBeNull();
    expect(screen.getByRole("link", { name: /12-05 05:00/ })).toBeTruthy();
    // P2-E(G-05):筛选生效时节头计数 = 渲染行数(1),不再是全量 4
    expect(screen.getByRole("heading", { name: "Reports (1)" })).toBeTruthy();
    // 组合出空 → 空态句 + 清筛选恢复
    fireEvent.click(screen.getByRole("button", { name: "Health round" }));
    expect(screen.getByText("No reports match these filters")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(await screen.findByRole("link", { name: /12-05 19:00/ })).toBeTruthy();
    // 清筛选后计数回全量(P2-E 反例)
    expect(screen.getByRole("heading", { name: "Reports (4)" })).toBeTruthy();
  });

  it("空列表:基准「暂无」空态 + 下一步「去轮次页」(G-06/B3);计数如实 (0)", async () => {
    const onGoRounds = vi.fn();
    vi.mocked(listOpsPackages).mockResolvedValue([]);
    renderSection({ onGoRounds });
    expect(await screen.findByText("No reports yet — run a round on the Rounds sub-tab first")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Reports (0)" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Run a round on Rounds" }));
    expect(onGoRounds).toHaveBeenCalledTimes(1);
  });

  it("行 = 整行真路由链接(href 带 report= 参数);点击走 onDetailChange(评审 P2-2:拉全文由父层回灌)", async () => {
    const view = renderSection({ detailName: null });
    const row = await screen.findByRole("link", { name: /12-05 05:00/ });
    expect(row.getAttribute("href")).toBe(`/admin?tab=ops&sub=archive&report=${encodeURIComponent("2026-12-05-0500-discover.md")}`);
    fireEvent.click(row);
    // 组件即发 onDetailChange(name);父层真路由接管后由 props 回灌拉全文
    expect(view.onDetailChange).toHaveBeenCalledWith("2026-12-05-0500-discover.md");
    expect(vi.mocked(readOpsPackage)).not.toHaveBeenCalled();
  });

  it("月分组第三个月起能开合(P1-1:缺省只展开前两组,显式态优先)", async () => {
    renderSection();
    const third = await screen.findByRole("button", { name: /2026-10/ });
    expect(third.getAttribute("aria-expanded")).toBe("false"); // 缺省收起(不在前两月)
    fireEvent.click(third);
    const thirdOpen = screen.getByRole("button", { name: /2026-10/ });
    expect(thirdOpen.getAttribute("aria-expanded")).toBe("true");
    // 行进 DOM(第三组的行可见)
    expect(screen.getByRole("link", { name: /10-20 10:30/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /2026-10/ }));
    expect(screen.getByRole("button", { name: /2026-10/ }).getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByRole("link", { name: /10-20 10:30/ })).toBeNull();
  });

  it("列表与详情同状态(P1-3:门红轮生成器标题直出「失败」,筛选/列表/详情同词)", async () => {
    const failHeadline = "健康轮 12-05 19:00 — 失败。有门红:G_PROBE。";
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-12-05-1900-health.md", size: 8192, modified: "2026-12-05T19:00:00+00:00", headline: failHeadline },
    ]);
    vi.mocked(readOpsPackage).mockResolvedValue(
      NEW_HEALTH.replace("| G_PROBE | PROBE | PASS |", "| G_PROBE | PROBE | FAIL |"),
    );
    const { rerender } = renderWithI18n(
      <OpsPackagesSection onUnauthorized={vi.fn()} roundTick={0} detailName={null}
        onDetailChange={vi.fn()} onGoRounds={vi.fn()} />,
    );
    // 列表行 = Failed(筛选 chip 同词 → 至少 chip + 行两条;P1-3 同状态)
    expect((await screen.findAllByText("Failed")).length).toBeGreaterThanOrEqual(2);
    // 详情头部 = 同一个词(同状态;改前列表 amber「要你裁」、详情 red「失败」两套)
    rerender(
      <OpsPackagesSection onUnauthorized={vi.fn()} roundTick={0} detailName="2026-12-05-1900-health.md"
        onDetailChange={vi.fn()} onGoRounds={vi.fn()} />,
    );
    expect(await screen.findAllByText("Failed").then((a) => a.length)).toBeGreaterThanOrEqual(1);
  });

  it("轮次收口(roundTick)重拉列表", async () => {
    const onUnauthorized = vi.fn(); // 稳定引用:rerender 不因回调换身份而重拉
    const { rerender } = renderWithI18n(
      <OpsPackagesSection onUnauthorized={onUnauthorized} roundTick={0} detailName={null}
        onDetailChange={vi.fn()} onGoRounds={vi.fn()} />,
    );
    await screen.findByRole("link", { name: /12-05 19:00/ });
    expect(listOpsPackages).toHaveBeenCalledTimes(1);
    rerender(<OpsPackagesSection onUnauthorized={onUnauthorized} roundTick={1} detailName={null}
      onDetailChange={vi.fn()} onGoRounds={vi.fn()} />);
    await waitFor(() => expect(listOpsPackages).toHaveBeenCalledTimes(2));
  });
});

// ── 存量旧报告状态翻译(#961 跟进 2026-12-07):行内一句 = 翻译句;
// 读不出 = 原标题原文(不编);筛选 chips 对旧报告同样生效(状态同一推导)。──

describe("OpsPackagesSection — 存量旧报告状态翻译(#961 跟进)", () => {
  it("旧标题行 = 翻译句 + title 恒原标题;读不出 = 原标题原文;「不用管」筛选筛得出旧报告", async () => {
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-12-02-1100-health.md", size: 100, modified: "2026-12-02T11:00:00+00:00",
        headline: "健康轮 12-02 11:00 — 有信号待看:抑制信号 1。",
        conclusion: "有信号待看:抑制信号 1。", tier_hint: "有信号待看:抑制信号 1。" },
      { name: "2026-11-22-health-1125.md", size: 100, modified: "2026-11-22T11:25:00+00:00",
        headline: "运营轮报告 2026-11-22-1125-health", conclusion: null, tier_hint: null },
    ]);
    renderSection();
    await screen.findByRole("link", { name: /12-02 11:00/ });
    // 旧标题翻译句在行里(标题原料在 tier_hint;句 = brief 闭集措辞);title = 原标题(G-04)
    expect(screen.getByTitle("健康轮 12-02 11:00 — 有信号待看:抑制信号 1。").textContent)
      .toContain("这轮 1 条信号都是老问题,已挂在处理中的工单里。");
    // 中间格式读不出(tier_hint 缺)→ 行里显原标题原文(不编)
    expect(screen.getByTitle("运营轮报告 2026-11-22-1125-health").textContent)
      .toContain("运营轮报告 2026-11-22-1125-health");
    // 筛选 chips 对旧报告同样生效(状态来自同一推导)
    fireEvent.click(screen.getByRole("button", { name: "No action" }));
    expect(screen.getByRole("heading", { name: "Reports (1)" })).toBeTruthy();
    expect(screen.queryByTitle("运营轮报告 2026-11-22-1125-health")).toBeNull();
  });
});

// ── 详情态:新格式(spec §1 段序;门对照表四块 = spec §2.1/§3.1)──

describe("OpsPackagesSection — 详情(新格式,spec report-content-spec.md)", () => {
  const NEW_NAME = "2026-12-05-1900-health.md";

  function renderDetail() {
    vi.mocked(readOpsPackage).mockResolvedValue(NEW_HEALTH);
    return renderSection({ detailName: NEW_NAME });
  }

  it("头部:标题收尾(轮型 · 钟面,无括号限定词)+ 状态词 + 人话结论一句", async () => {
    renderDetail();
    expect(await screen.findByRole("heading", { name: "Health round · 12-05 19:00" })).toBeTruthy();
    expect(screen.getByText("No action")).toBeTruthy();
    expect(screen.getByText("这轮没有需要你看的新事;3 条信号都是老问题,已挂在处理中的工单里。")).toBeTruthy();
    // 节头详情态不带计数(计数属列表面,G-05)
    expect(screen.getByRole("heading", { name: /^Reports$/ })).toBeTruthy();
  });

  it("正文人话段按 spec 段序(文件序逐字);门缺省折叠(全过),展开见逐门行", async () => {
    renderDetail();
    await screen.findByText("这轮没有需要你看的新事;3 条信号都是老问题,已挂在处理中的工单里。");
    // 段序(文件序;门/原始记录单独走)
    const hs = screen.getAllByRole("heading", { level: 3 }).map((h) => h.textContent);
    // 段头带条数(评审 P2-7c:「自动处理了什么(3 条)」)
    expect(hs.some((h) => h.startsWith("自动处理了什么"))).toBe(true);
    expect(hs[hs.findIndex((h) => h.startsWith("自动处理了什么"))]).toBe("自动处理了什么(3 条)");
    expect(hs.indexOf("自动处理了什么(3 条)")).toBeLessThan(hs.indexOf("这轮查了什么"));
    expect(hs.indexOf("这轮查了什么")).toBeLessThan(hs.indexOf("没做的检查"));
    // S-3/P2-4:门区不再误用 aria-label(详情态只有一个「Reports」region)
    expect(screen.getAllByRole("region", { name: "Reports" })).toHaveLength(1);
    // 门全过提示 + 缺省折叠(折叠是呈现层,证据在文件里)
    expect(screen.getByText("All 10 gates passed")).toBeTruthy();
    expect(screen.queryByText("G_PROBE")).toBeNull();
    fireEvent.click(screen.getByText("Show all 10 gates"));
    // S-2:展开后标签随开合变(D-14 状态带文字)
    expect(screen.getByText("Hide all 10 gates")).toBeTruthy();
    // 门行 = 人话名 · 过/没过 · 人话数字(#961 修批第 4 条);机器串只在 title(G-04)
    const probeRow = screen.getAllByTitle(/urls_n=147/)[0];
    expect(probeRow.textContent).toContain("After probing sources");
    expect(probeRow.textContent).toContain("147 addresses, 147 probed, 3 flagged");
    expect(probeRow.textContent).not.toContain("urls_n");
    expect(screen.queryByText("G_PROBE")).toBeNull();
  });

  it("门行整行折叠(#961 跟进):点行展开/收起(aria-expanded),四块在面板里;逐行「这是干嘛的?」文字钮退役", async () => {
    renderDetail();
    await screen.findByText("All 10 gates passed");
    fireEvent.click(screen.getByText("Show all 10 gates"));
    // 整行 = button(键盘 Enter/Space 同);缺省收起;aria 词条 = 展开说明
    const row = screen.getAllByRole("button", { name: /Show details/ })[0];
    expect(row.getAttribute("aria-expanded")).toBe("false");
    // P1-2 修批:可及名 = 按钮内容(sr-only 补充展开/收起词,不设 aria-label)——
    // 「过/没过」与人话数字都在可及名里(变异:去 sr-only → 本用例红)
    expect(row.textContent).toContain("passed");
    expect(row.textContent).toContain("147 addresses, 147 probed, 3 flagged");
    expect(screen.queryByText("What this step does")).toBeNull();
    fireEvent.click(row);
    const openRow = screen.getAllByRole("button", { name: /Hide details/ })[0];
    expect(openRow.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByText("What this step does")).toBeTruthy();
    expect(screen.getByText("What the gate checks")).toBeTruthy();
    expect(screen.getByText("This round's numbers")).toBeTruthy();
    expect(screen.getByText("What failing means")).toBeTruthy();
    expect(screen.getByText("Files it read")).toBeTruthy();
    // P2-8b:在展开的 dl 内断言「读了哪些文件」的 dd 值(正文 bullet 里本就有的
    // 文件名不算数)
    const filesRow = screen.getByText("Files it read").closest("div");
    expect(filesRow?.querySelector("dd")?.textContent).toContain("01-probe-summary.json");
    // P2-2 修批:面板「这轮的数字」= 人话数字,机器串只进 title(G-04)
    const numbersRow = screen.getByText("This round's numbers").closest("div");
    expect(numbersRow?.querySelector("dd")?.getAttribute("title")).toContain("urls_n=147");
    expect(numbersRow?.querySelector("dd")?.textContent).toContain("147 addresses, 147 probed, 3 flagged");
    expect(numbersRow?.querySelector("dd")?.textContent).not.toContain("urls_n");
    // P2-3 修批:chevron 旋转过 prefers-reduced-motion(D-10)
    expect(openRow.querySelector("svg")?.getAttribute("class")).toContain("motion-reduce:transition-none");
    // 再点收起;逐行可见文字「这是干嘛的?」不再存在(变异:删展开逻辑 → 本用例红)
    fireEvent.click(openRow);
    expect(screen.getAllByRole("button", { name: /Show details/ })[0].getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByText("What this step does")).toBeNull();
    expect(screen.queryByText("What is this?")).toBeNull();
  });

  it("没过的门缺省展开置顶(P2-8a:换靠后的门断言它在第一行);元数据网格入场", async () => {
    vi.mocked(readOpsPackage).mockResolvedValue(
      NEW_HEALTH.replace("| G_CLOSE | CLOSE | PASS |", "| G_CLOSE | CLOSE | FAIL |"),
    );
    renderSection({ detailName: NEW_NAME });
    await screen.findByText(/1 gates failed/);
    // 有没过的:折叠缺省展开;置顶 = 排序后的第一行是没过的门(G_CLOSE 原在末位;
    // 删 sort 此断言会红——改前用例换的是本就置顶的 G_PROBE,属空绿)
    const gatesSection = screen.getByText(/1 gates failed/).closest("section");
    const firstRow = gatesSection?.querySelector("li");
    expect(firstRow?.querySelector("[title]")?.getAttribute("title")).toContain("G_CLOSE");
    expect(screen.getByText("Failed")).toBeTruthy();
    // P2-10(S-3 补断言):失败行走 destructive 令牌,不回退自调 red-* 类
    expect(firstRow?.className).toContain("text-destructive");
    expect(firstRow?.className).not.toContain("text-red-");
    // 元数据(成本行解析;spec §1.5;#961 第 6 条人话耗时;#961 评审 P2-5 金额人话 + title)
    expect(screen.getByText("Duration")).toBeTruthy();
    // en 词条(durMin="min" durSec="s"):1 分 01 秒的 en 形
    expect(screen.getByText("1 min 01 s")).toBeTruthy();
    expect(screen.getByText("in 8765 · out 689 · total 9454")).toBeTruthy();
    expect(screen.getByText("¥0.0017")).toBeTruthy();
    expect(screen.getByTitle("¥0.00165925")).toBeTruthy();
    expect(screen.getByText("¥0.037 of ¥30")).toBeTruthy();
  });

  it("原始记录缺省折叠;点开见概览表;查看原始 Markdown = 全文逐字;返回人话视图", async () => {
    renderDetail();
    await screen.findByText("All 10 gates passed");
    // 折叠时概览不在场(原文档的「## 概览」由 MarkdownDoc 渲染成 heading,文字 = 概览)
    expect(screen.queryByRole("heading", { name: "概览" })).toBeNull();
    fireEvent.click(screen.getByText(/Raw record \(\d+ lines\)/));
    expect(screen.getByRole("heading", { name: "概览" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "View raw Markdown" }));
    expect(screen.getByRole("heading", { level: 1, name: /健康轮 12-05 19:00/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Back to human view" }));
    expect(screen.getByText("All 10 gates passed")).toBeTruthy();
  });

  it("发现轮详情:三档=要你裁;门 6 道对照表落在发现轮名单", async () => {
    vi.mocked(readOpsPackage).mockResolvedValue(NEW_DISCOVER);
    renderSection({ detailName: "2026-12-05-0500-discover.md" });
    expect(await screen.findByText("Your call")).toBeTruthy();
    expect(screen.getByText(/这轮找到 3 个值得加的数据源/)).toBeTruthy();
    fireEvent.click(screen.getByText("Show all 6 gates"));
    // 门行显人话名(#961 第 4 条),机器门名只在 title
    expect(screen.getByTitle(/候选宇宙 84/)).toBeTruthy();
    expect(screen.getByTitle(/入队 3/)).toBeTruthy();
  });

  it("#961 修批第 3/5/7 条:工单 id 缩显、没做的检查分隔、成本段不渲染、自动处理条目带主机名", async () => {
    renderDetail();
    await screen.findByText("这轮没有需要你看的新事;3 条信号都是老问题,已挂在处理中的工单里。");
    // 工单 id 页面显尾段「…hex」,title = 完整 id(文件里写完整)
    const ticket = screen.getAllByTitle("2026-12-04-item-acf3cb899c")[0]; // hosteons/spartanhost 两行同票
    expect(ticket.textContent).toBe("…acf3cb899c");
    // 自动处理条目 = 主机名 的 文件名 + 现象(生成器 #961 第 3 条)
    expect(screen.getByText(/blocklist\.greensnow\.co 的 greensnow\.txt 打不开\(503\)/)).toBeTruthy();
    expect(screen.getByText(/hosteons\.com 的 hosteons\.geofeed\.txt 675 天没更新\(最后 2025-01-29\)/)).toBeTruthy();
    // 没做的检查(#961 第 5 条分隔 + 评审 P2-6;复审 P2-C):人话句进正文,
    // 原始 reason 进 title,行尾「 — 工件」出处以等宽字体补回正文尾
    const audit = screen.getByTitle(/SAME_START_AUDIT IP_RADAR_SAME_START_AUDIT 未开/).closest("li");
    expect(audit?.textContent).toContain(" — 这轮没开(开关缺省关,生产定时任务里才开)。不影响本轮结论。");
    expect(audit?.textContent).not.toContain("原因原文"); // 原文只在 title,不占正文
    expect(audit?.textContent).toContain(" — 08b-same-start-audit.json"); // P2-C:工件出处回正文
    const titled = audit?.querySelectorAll("[title]");
    expect(titled?.[titled.length - 1]?.getAttribute("title")).toContain("08b-same-start-audit.json"); // title 也带出处
    // 成本段不再单列(#961 第 7 条);门段首行总评在文件里,页面走门折叠壳
    const hs = screen.getAllByRole("heading", { level: 3 }).map((h) => h.textContent);
    expect(hs).not.toContain("成本");
  });

  it("迟到失败被 dead 守卫丢弃(S-8:先开 A 后开 B,A 的失败不盖上 B)", async () => {
    let rejectA: (e: unknown) => void = () => {};
    const failA = new Promise<string>((_res, rej) => { rejectA = rej; });
    vi.mocked(readOpsPackage)
      .mockReturnValueOnce(failA) // A 的拉取挂起
      .mockResolvedValueOnce(NEW_HEALTH); // B 正常抵达
    const { rerender } = renderWithI18n(
      <OpsPackagesSection onUnauthorized={vi.fn()} roundTick={0} detailName={null}
        onDetailChange={vi.fn()} onGoRounds={vi.fn()} />,
    );
    rerender(
      <OpsPackagesSection onUnauthorized={vi.fn()} roundTick={0} detailName="a.md"
        onDetailChange={vi.fn()} onGoRounds={vi.fn()} />,
    );
    await waitFor(() => expect(readOpsPackage).toHaveBeenCalledTimes(1));
    rerender(
      <OpsPackagesSection onUnauthorized={vi.fn()} roundTick={0} detailName="2026-12-05-1900-health.md"
        onDetailChange={vi.fn()} onGoRounds={vi.fn()} />,
    );
    expect(await screen.findByRole("heading", { name: "Health round · 12-05 19:00" })).toBeTruthy();
    // A 迟到失败:catch 里 dead 守卫丢弃,不出 alert、不盖掉 B 的内容
    rejectA(new Error("late boom"));
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("heading", { name: "Health round · 12-05 19:00" })).toBeTruthy();
  });

  it("返回列表按钮 → onDetailChange(null);判例引用点开全文弹窗(票 #156 行为保留)", async () => {
    vi.mocked(readOpsPackage).mockResolvedValue(NEW_HEALTH_WITH_REF);
    vi.mocked(readOpsPrecedent).mockResolvedValue(PRECEDENT_TEXT);
    const { onDetailChange } = renderSection({ detailName: NEW_NAME });
    fireEvent.click(await screen.findByRole("button", { name: "← Back to reports" }));
    expect(onDetailChange).toHaveBeenCalledWith(null);
    // 判例 inline 链接(呈现层把 *.md 渲染成按钮)→ 全文弹窗
    fireEvent.click(await screen.findByRole("button", { name: "2026-10-18-blocklist-de-legit.md" }));
    expect(vi.mocked(readOpsPrecedent)).toHaveBeenCalledWith("2026-10-18-blocklist-de-legit.md");
    expect(await screen.findByText(/# 判例:blocklist-de-legit/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
  });
});

// ── 详情态:旧格式(降级增强)与早期包(降级 MarkdownDoc)──

describe("OpsPackagesSection — 详情(旧格式 / 早期包降级)", () => {
  it("旧格式:相位表换「这一轮做了什么」步骤列表;信封 JSON 缺省折叠;旧表无读取列对照表仍可用", async () => {
    vi.mocked(readOpsPackage).mockResolvedValue(LEGACY);
    renderSection({ detailName: "2026-11-22-health-1125.md" });
    expect(await screen.findByRole("heading", { name: "What this round did" })).toBeTruthy();
    // 步骤行:相位中文名/英文名 + 状态带文字(D-14;en → Probe done)
    expect(screen.getByText("Probe")).toBeTruthy();
    // 信封 JSON 折叠壳(逐字保留,点开见 JSON)
    expect(screen.queryByText(/"round":/)).toBeNull();
    fireEvent.click(screen.getByText(/Raw record JSON \(\d+ lines\)/));
    expect(screen.getByText(/"round":/)).toBeTruthy();
    // 门表(9 道;旧格式无读取列 → 对照表 qFiles 块不出现,宁少算);门行人话名,#961 第 4 条
    fireEvent.click(screen.getByText("Show all 9 gates"));
    expect(screen.getByTitle(/G_PROBE/)).toBeTruthy();
    fireEvent.click(screen.getAllByRole("button", { name: /Show details/ })[0]);
    expect(screen.queryByText("Files it read")).toBeNull();
  });

  it("早期包:一行副注(D-08 只说一次)+ 全文直出,不渲染折叠壳", async () => {
    vi.mocked(readOpsPackage).mockResolvedValue(EARLY_TEXT);
    renderSection({ detailName: "2026-10-20-discover-1030.md" });
    expect(await screen.findByText("Legacy-format report (before 2026-10-23), read-only archive")).toBeTruthy();
    expect(screen.getByText(/无门节的旧包全文/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Raw record/ })).toBeNull();
    expect(screen.queryByRole("button", { name: "Show all" })).toBeNull();
  });

  it("只读面零写路径(票 #156):无三动作按钮、postOpsRuling 永不被调;判例全文弹窗照常", async () => {
    vi.mocked(readOpsPackage).mockResolvedValue(EARLY_TEXT.replace("旧包全文", "引用 2026-10-18-blocklist-de-legit.md"));
    vi.mocked(readOpsPrecedent).mockResolvedValue(PRECEDENT_TEXT);
    renderSection({ detailName: "2026-10-20-discover-1030.md" });
    // inline 渲染把 *.md 拆成按钮(句子其余部分在旁 span),按钮点名即判例引用
    const ref = await screen.findByRole("button", { name: "2026-10-18-blocklist-de-legit.md" });
    expect(ref.textContent).toBe("2026-10-18-blocklist-de-legit.md");
    expect(screen.queryByRole("button", { name: "Agree" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Overrule" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Amend" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "2026-10-18-blocklist-de-legit.md" }));
    expect(await screen.findByText(/# 判例:blocklist-de-legit/)).toBeTruthy();
    expect(vi.mocked(postOpsRuling)).not.toHaveBeenCalled();
  });

  it("加载失败:alert 行内报错(浅表 red 语义令牌)", async () => {
    vi.mocked(readOpsPackage).mockRejectedValue(new Error("boom"));
    renderSection({ detailName: "2026-12-05-1900-health.md" });
    expect(await screen.findByRole("alert")).toBeTruthy();
  });
});
