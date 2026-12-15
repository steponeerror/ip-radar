import { describe, it, expect } from "vitest";
import { screen, fireEvent } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { ensureOpenCC } from "../../i18n/opencc";
import { translate } from "../../i18n/translate";
import { SourceDetailRow } from "../SourceDetailRow";
import type { ClassificationDetail } from "../../api";

const base: ClassificationDetail = { source: "otx", verdict: "malicious", reliability: 0.9 };

describe("SourceDetailRow", () => {
  it("always renders source and reliability", () => {
    renderWithI18n(<SourceDetailRow detail={base} />);
    expect(screen.getByText(/otx/)).toBeInTheDocument();
    expect(screen.getByText(/rel 0\.9/)).toBeInTheDocument();
  });

  it("renders the per-source verdict chip with localized label and tooltip", () => {
    renderWithI18n(<SourceDetailRow detail={{ ...base, verdict: "informational" }} />);
    const chip = screen.getByText("Informational");
    expect(chip).toBeInTheDocument();
    expect(chip.getAttribute("title")).toBe("This source's verdict stamp for the record");
  });

  it("styles unknown verdict codes with the informational fallback", () => {
    renderWithI18n(<SourceDetailRow detail={{ ...base, verdict: "weird" }} />);
    // missing label key → raw key text; style falls back to informational ring
    const chip = screen.getByText("verdict.weird");
    expect(chip.className).toContain("bg-zinc-500/15");
    expect(chip.className).toContain("ring-zinc-500/25");
  });

  it("renders all optional fields when present", () => {
    const d: ClassificationDetail = {
      ...base,
      malware_name: "remcos",
      comment: "sinkholed by abuse.ch",
      tags: ["c2", "botnet"],
      reporter_count: 4,
      native_confidence: 85,
      first_seen: "2026-07-01T00:00:00+00:00",
      last_seen: "2026-08-15T00:00:00+00:00",
      native_categories: ["PUB"],
    };
    renderWithI18n(<SourceDetailRow detail={d} />);
    expect(screen.getByText(/malware: remcos/)).toBeInTheDocument();
    expect(screen.getByText(/reporters: 4/)).toBeInTheDocument();
    expect(screen.getByText(/\[c2\]/)).toBeInTheDocument();
    expect(screen.getByText(/\[PUB\]/)).toBeInTheDocument();
    expect(screen.getByText(/native 85/)).toBeInTheDocument();
    expect(screen.getByText(/first 2026-07-01/)).toBeInTheDocument();
    expect(screen.getByText(/last 2026-08-15/)).toBeInTheDocument();
  });

  it("omits optional lines and the extra toggle when absent", () => {
    renderWithI18n(<SourceDetailRow detail={base} />);
    expect(screen.queryByText(/malware:/)).not.toBeInTheDocument();
    expect(screen.queryByText(/reporters:/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("truncates long comments and exposes the full text via title", () => {
    const long = "x".repeat(60);
    const d: ClassificationDetail = { ...base, comment: long };
    renderWithI18n(<SourceDetailRow detail={d} />);
    const node = screen.getByText(/comment:/);
    expect(node.getAttribute("title")).toBe(long);
    expect(node.textContent).toContain("…");
  });

  it("toggles the extra key/value block", () => {
    const d: ClassificationDetail = {
      ...base,
      extra: { foo: "bar", n: 1, b: true },
    };
    renderWithI18n(<SourceDetailRow detail={d} />);
    const toggle = screen.getByRole("button", { name: /extra 3 keys/i });
    const rowText = () => document.body.textContent ?? "";
    fireEvent.click(toggle);
    expect(rowText()).toContain("foo: ");
    expect(rowText()).toContain('"bar"');
  });

  it("renders native_categories as chips", () => {
    const d: ClassificationDetail = { ...base, native_categories: ["15", "16"] };
    renderWithI18n(<SourceDetailRow detail={d} />);
    expect(screen.getByText(/\[15\]/)).toBeInTheDocument();
    expect(screen.getByText(/\[16\]/)).toBeInTheDocument();
  });

  it("renders the full scanner self-declared-range label chip (SR-T3 #214)", async () => {
    // spec §5:scanner 证人行 native 标签「研究扫描 · <厂商/机构>(自报段)」
    // 全文出 chip(通用 native_categories 渲染,零新 UI 机制;钉法照上例)。
    // 2026-10-26 i18n 裁定:展示面跟 locale 走(zh-CN 必须与后端原字面量逐字一致,
    // zh-TW 由 OpenCC 派生,en 英文;非自报段形状仍原样透传)。
    await ensureOpenCC();  // 转换器同步就绪再渲染(生产路径 = Provider 异步武装后重渲染)
    const d: ClassificationDetail = {
      source: "scanner_ranges",
      verdict: "malicious",
      reliability: 0.9,
      native_categories: ["研究扫描 · Stretchoid(自报段)"],
    };
    const cases = [
      ["en", "[Research scanning · Stretchoid (self-declared range)]"],
      ["zh-CN", "[研究扫描 · Stretchoid(自报段)]"],
      ["zh-TW", "[研究掃描 · Stretchoid(自報段)]"],
    ] as const;
    for (const [locale, expected] of cases) {
      const { unmount } = renderWithI18n(<SourceDetailRow detail={d} />, { locale });
      expect(screen.getByText(expected)).toBeInTheDocument();
      unmount();
    }
  });

  it("ignores retired extra.native_type (fallback removed)", () => {
    const d: ClassificationDetail = { ...base, extra: { native_type: "PUB" } };
    renderWithI18n(<SourceDetailRow detail={d} />);
    expect(screen.queryByText(/\[PUB\]/)).not.toBeInTheDocument();  // fallback gone
  });

  it("sbl_id and urls render as links, others plain", () => {
    const d: ClassificationDetail = {
      ...base,
      extra: { sbl_id: "SBL123456", tweet_url: "https://x.com/p/1", port: 80 },
    };
    renderWithI18n(<SourceDetailRow detail={d} />);
    fireEvent.click(screen.getByRole("button", { name: /extra 3 keys/i }));
    const sbl = screen.getByRole("link", { name: "SBL123456" }) as HTMLAnchorElement;
    expect(sbl.href).toBe("https://check.spamhaus.org/sbl/query/SBL123456");
    expect(sbl.target).toBe("_blank");
    const tweet = screen.getByRole("link", { name: "https://x.com/p/1" }) as HTMLAnchorElement;
    expect(tweet.href).toBe("https://x.com/p/1");
    // non-link values render as bare JSON text (no quotes stripped)
    expect(screen.getByText((c, el) => c === "80" && el?.className.includes("break-all") === false)).toBeTruthy();
  });

  // honyport 自建蜜罐观测可读行(#273;spec 2026-11-02 §1 证据语义:只报
  // 事实「30 天内观测到攻击,共 X 次」+ 服务列表 + 最后观测,不评
  // severity)。字段契约 = backend HonyportSource.parse_row(#272,
  // tests/sources/test_honyport.py::test_query_evidence_shape):服务 →
  // native_categories 列表、last_seen ISO 串、计数 → extra.total_events。
  const honyportDetail = (over: Partial<ClassificationDetail> = {}): ClassificationDetail => ({
    source: "honyport",
    verdict: "malicious",
    reliability: 0.85,
    native_categories: ["mssql", "ssh"],
    last_seen: "2026-11-01T17:53:43Z",
    extra: { total_events: 11663 },
    ...over,
  });

  it("honyport: observed line renders count + service list + last seen (#273)", () => {
    renderWithI18n(<SourceDetailRow detail={honyportDetail()} />);
    const text = document.body.textContent ?? "";
    expect(text).toContain("Observed attacks in the last 30 days: 11663 total");
    expect(text).toContain("services: mssql, ssh");
    expect(text).toContain("last seen 2026-11-01");
  });

  it("honyport: zh-CN verbatim copy 「30 天内观测到攻击,共 X 次」(#273)", () => {
    expect(translate("zh-CN", "sourceDetail.honeypotObserved", { n: 962 }))
      .toBe("30 天内观测到攻击,共 962 次");
    expect(translate("zh-CN", "sourceDetail.honeypotServices")).toBe("服务");
    expect(translate("zh-CN", "sourceDetail.honeypotLastSeen")).toBe("最后观测");
  });

  it("honyport without extra.total_events renders generic row only", () => {
    renderWithI18n(<SourceDetailRow detail={honyportDetail({ extra: undefined })} />);
    const text = document.body.textContent ?? "";
    expect(text).not.toContain("30 days");
    expect(text).not.toContain("last seen");   // 通用行只有「last <date>」
    expect(text).toContain("last 2026-11-01"); // 通用槽照常
  });

  it("non-honyport source carrying total_events extra gets no observed line", () => {
    renderWithI18n(<SourceDetailRow detail={honyportDetail({ source: "feodo" })} />);
    expect(document.body.textContent ?? "").not.toContain("30 days");
  });

  // honyport 二期手法明细(#283;spec 2026-11-03 §4):消费 extra.techniques
  // 八字段(契约 = backend HonyportSource._TECHNIQUES_FIELDS,票 A 冻结)。
  // 主渲染 commands(前 3 + 共 N 条截断计数)、CVE 纯文本徽标(不链接
  // 外站,纯本地红线精神)、user_agents 直列;protocols/statuses/
  // actions/stages/paths 进折叠;空字段一律不渲染;文案沿用一期「30 天内
  // 观测到」只报事实口径。
  const fullTechniques = {
    commands: [
      "/bin/./uname -s -v -n -r -m",
      "lspci | grep x | cut -f5- -d ' '",
      "nvidia-smi",
      "curl http://x/1",
      "wget http://x/2",
    ],
    cves: ["CVE-2026-109618", "CVE-2026-109619"],   // 真样例锚(spec §1,109.105.210.2)
    user_agents: ["python-requests/2.31.0"],          // 真样例锚(spec §1)
    protocols: ["tcp"],
    statuses: ["401"],
    actions: ["brute-force"],
    stages: ["exploit"],
    paths: ["/phpmyadmin/"],
  };
  const techniquesDetail = (techniques: unknown): ClassificationDetail =>
    honyportDetail({ extra: { total_events: 11663, techniques } });

  it("honyport techniques: commands truncated to first 3 + total count (#283)", () => {
    renderWithI18n(<SourceDetailRow detail={techniquesDetail(fullTechniques)} />);
    const text = document.body.textContent ?? "";
    expect(text).toContain("commands: /bin/./uname -s -v -n -r -m");
    expect(text).toContain("nvidia-smi");
    expect(text).not.toContain("curl http://x/1");   // 第 4 条起截断
    expect(text).not.toContain("wget http://x/2");
    expect(text).toContain("5 total");               // 共 N 条计数(en 口径对齐一期 {n} total)
  });

  it("honyport techniques: CVE badges are plain text, never links (#283)", () => {
    renderWithI18n(<SourceDetailRow detail={techniquesDetail(fullTechniques)} />);
    const badge = screen.getByText("CVE-2026-109618");
    expect(badge.tagName).toBe("SPAN");              // 纯文本徽标,非 <a>
    expect(screen.queryByRole("link")).toBeNull();   // 不链接外站(纯本地红线)
    expect(screen.getByText("CVE-2026-109619")).toBeInTheDocument();
  });

  it("honyport techniques: user_agents listed directly (#283)", () => {
    renderWithI18n(<SourceDetailRow detail={techniquesDetail(fullTechniques)} />);
    expect(document.body.textContent ?? "").toContain(
      "user agents: python-requests/2.31.0");
  });

  it("honyport techniques: five minor fields behind fold toggle (#283)", () => {
    renderWithI18n(<SourceDetailRow detail={techniquesDetail(fullTechniques)} />);
    expect(document.body.textContent ?? "").not.toContain("protocols: tcp");
    fireEvent.click(screen.getByRole("button", { name: /techniques detail/i }));
    const text = document.body.textContent ?? "";
    expect(text).toContain("protocols: tcp");
    expect(text).toContain("statuses: 401");
    expect(text).toContain("actions: brute-force");
    expect(text).toContain("stages: exploit");
    expect(text).toContain("paths: /phpmyadmin/");
  });

  it("honyport techniques: empty fields render nothing (#283)", () => {
    renderWithI18n(
      <SourceDetailRow
        detail={techniquesDetail({
          commands: ["/bin/sh"], cves: [], user_agents: [],
          protocols: [], statuses: [], actions: [], stages: [], paths: [],
        })}
      />,
    );
    const text = document.body.textContent ?? "";
    expect(text).toContain("commands: /bin/sh");
    expect(text).not.toContain("CVE:");
    expect(text).not.toContain("user agents:");
    expect(screen.queryByRole("button", { name: /techniques detail/i })).toBeNull();
    expect(text.match(/ total/g) ?? []).toHaveLength(1);  // 仅观测行计数,无截断计数
  });

  it("honyport techniques: fold renders when main trio all empty (#283)", () => {
    renderWithI18n(
      <SourceDetailRow
        detail={techniquesDetail({
          commands: [], cves: [], user_agents: [],
          protocols: ["tcp"], statuses: [], actions: [], stages: [], paths: [],
        })}
      />,
    );
    expect(document.body.textContent ?? "").not.toContain("commands:");
    fireEvent.click(screen.getByRole("button", { name: /techniques detail/i }));
    expect(document.body.textContent ?? "").toContain("protocols: tcp");
  });

  it("honyport techniques: non-array values degrade to absent, no crash (\u7ec8\u5ba1 P2-B1)", () => {
    // \u7ec8\u5ba1 P2-B1:\u540e\u7aef _load_techniques \u5df2\u6309\u503c\u7c7b\u578b\u95f8 fail-loud
    // \u62d2\u6536\u975e\u6570\u7ec4\u5b57\u6bb5(honyport.py \u7ec8\u5ba1\u4fee\u590d\u6279)\uff1b\u524d\u7aef\u9632\u7ebf\u7167\u65e7 =
    // nonEmptyStrings \u7684 Array.isArray \u68c0\u67e5 + techniquesView \u7684
    // typeof \u68c0\u67e5\uff1a\u7578\u5f62\u503c\u4e00\u5f8b\u6309\u7f3a\u5e2d\u5904\u7406\uff0c\u4e0d\u6e32\u67d3\u4e0d\u70b8\u884c\uff0c\u5065\u5eb7\u5b57\u6bb5\u7167\u5e38\u3002
    const { unmount } = renderWithI18n(
      <SourceDetailRow
        detail={techniquesDetail({
          commands: "oops-not-an-array",
          cves: ["CVE-2026-109618"],
          user_agents: [],
          protocols: [], statuses: [], actions: [], stages: [], paths: [],
        })}
      />,
    );
    let text = document.body.textContent ?? "";
    expect(text).not.toContain("oops-not-an-array");   // \u7578\u5f62\u5b57\u6bb5\u4e0d\u6e32\u67d3
    expect(text).not.toContain("commands:");           // \u6309\u7f3a\u5e2d\uff0c\u975e\u9010\u5b57\u62c6\u5f00\u5217
    expect(text).toContain("CVE-2026-109618");          // \u5065\u5eb7\u5b57\u6bb5\u7167\u5e38
    unmount();
    // techniques \u6574\u4f53\u4e3a\u5b57\u7b26\u4e32\uff1a\u540c\u6837\u964d\u7ea7\u4e3a\u65e0 techniques UI\uff0c\u4e0d\u5d29
    renderWithI18n(<SourceDetailRow detail={techniquesDetail("not-an-object")} />);
    text = document.body.textContent ?? "";
    expect(text).not.toContain("commands:");
    expect(screen.queryByRole("button", { name: /techniques detail/i })).toBeNull();
  });

  it("honyport techniques key excluded from generic extra fold (#283)", () => {
    renderWithI18n(<SourceDetailRow detail={techniquesDetail(fullTechniques)} />);
    const toggle = screen.getByRole("button", { name: /extra 1 keys/i });  // techniques 不计入
    fireEvent.click(toggle);
    const text = document.body.textContent ?? "";
    expect(text).toContain("total_events: 11663");
    expect(text).not.toContain('"techniques"');   // 可读渲染替代原始 JSON,同一事实不双列
  });

  it("honyport without techniques keeps phase-1 shape (#283)", () => {
    renderWithI18n(<SourceDetailRow detail={honyportDetail()} />);
    const text = document.body.textContent ?? "";
    expect(text).not.toContain("commands:");
    expect(screen.queryByRole("button", { name: /techniques detail/i })).toBeNull();
    expect(screen.getByRole("button", { name: /extra 1 keys/i })).toBeInTheDocument();
  });

  it("non-honyport extra.techniques gets no techniques UI (#283)", () => {
    renderWithI18n(
      <SourceDetailRow detail={{ ...techniquesDetail(fullTechniques), source: "feodo" }} />,
    );
    const text = document.body.textContent ?? "";
    expect(text).not.toContain("commands: ");
    expect(text).not.toContain("user agents:");
    expect(screen.queryByRole("button", { name: /techniques detail/i })).toBeNull();
  });

  it("honyport techniques: zh-CN verbatim copy (#283)", () => {
    expect(translate("zh-CN", "sourceDetail.honeypotCommands")).toBe("命令");
    expect(translate("zh-CN", "sourceDetail.honeypotCves")).toBe("CVE");
    expect(translate("zh-CN", "sourceDetail.honeypotUserAgents")).toBe("浏览器标识");
    expect(translate("zh-CN", "sourceDetail.honeypotTotal", { n: 6 })).toBe("共 6 条");
    expect(translate("zh-CN", "sourceDetail.honeypotTechniques")).toBe("手法明细");
    expect(translate("zh-CN", "sourceDetail.honeypotProtocols")).toBe("协议");
    expect(translate("zh-CN", "sourceDetail.honeypotStatuses")).toBe("状态");
    expect(translate("zh-CN", "sourceDetail.honeypotActions")).toBe("动作");
    expect(translate("zh-CN", "sourceDetail.honeypotStages")).toBe("阶段");
    expect(translate("zh-CN", "sourceDetail.honeypotPaths")).toBe("路径");
  });

  // ── #1017 Ransomware.live:证据行的团伙归属与署名(B3 §4.4)──
  // extra 字段契约 = design.md §3.3(IP 行 extra.group_*;键行同源点名);
  // 点名只对 ransomware_live 成立,先例 = HONYPORT(同文件 :29)。
  const rwDetail = (over: Partial<ClassificationDetail> = {}): ClassificationDetail => ({
    source: "ransomware_live",
    verdict: "malicious",
    reliability: 0.7,
    extra: { group_name: "akira", group_url: "https://www.ransomware.live/group/akira" },
    ...over,
  });

  it("ransomware_live: group name links to group_url, attribution links to the site", () => {
    renderWithI18n(<SourceDetailRow detail={rwDetail()} />);
    const group = screen.getByRole("link", { name: "akira" }) as HTMLAnchorElement;
    expect(group.href).toBe("https://www.ransomware.live/group/akira");
    expect(group.target).toBe("_blank");
    expect(document.body.textContent ?? "").toContain("Group:");
    const attribution = screen.getByRole("link", { name: "Source: Ransomware.live" }) as HTMLAnchorElement;
    expect(attribution.href).toBe("https://www.ransomware.live/");
    expect(attribution.target).toBe("_blank");
  });

  it("ransomware_live: group aliases rendered light after the name", () => {
    renderWithI18n(
      <SourceDetailRow detail={rwDetail({ extra: { group_name: "akira", group_aliases: ["Pandora", "X"] } })} />,
    );
    expect(document.body.textContent ?? "").toContain("Aliases: Pandora, X");
  });

  it("ransomware_live: zh-CN verbatim copy (#1017)", () => {
    expect(translate("zh-CN", "sourceDetail.ransomwareGroup")).toBe("团伙");
    expect(translate("zh-CN", "result.relatedObjects.aliases")).toBe("别名");
    expect(translate("zh-CN", "sourceDetail.sourceRansomwarelive")).toBe("Source: Ransomware.live");
  });

  it("ransomware_live without group_url: plain name, attribution link stays", () => {
    renderWithI18n(<SourceDetailRow detail={rwDetail({ extra: { group_name: "akira" } })} />);
    expect(screen.queryByRole("link", { name: "akira" })).toBeNull();
    expect(screen.getByText("akira")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Source: Ransomware.live" })).toBeInTheDocument();
  });

  it("ransomware_live: taken-over group keys stay out of the extra fold (#1017)", () => {
    renderWithI18n(
      <SourceDetailRow
        detail={rwDetail({
          extra: {
            port: 80,
            source_url: "https://example.net/a",
            group_name: "akira",
            group_url: "https://www.ransomware.live/group/akira",
            group_stix_id: "intrusion-set--x",
            group_first_seen: "2022-03-01T00:00:00Z",
            group_aliases: ["Pandora"],
            indicator_stix_id: "indicator--y",
          },
        })}
      />,
    );
    const toggle = screen.getByRole("button", { name: /extra 2 keys/i });   // 被接管的六个键不计入
    fireEvent.click(toggle);
    const text = document.body.textContent ?? "";
    expect(text).toContain("port: ");
    expect(text).toContain("source_url: ");
    expect(text).not.toContain("group_stix_id");                            // 只收走不显示
    expect(text).not.toContain("indicator_stix_id");
    expect(text).not.toContain("group_first_seen");
    expect(text).not.toContain("2022-03-01");                               // 值也不漏进折叠
    expect(screen.getByText(/First seen 2022/)).toBeInTheDocument();        // B-1:首见年份在团伙行显示
    expect(screen.getByText(/Aliases: Pandora/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "https://example.net/a" })).toBeInTheDocument();
  });

  it("ransomware_live: non-http(s) group_url stays plain text without an anchor (fix-B3 P2-3)", () => {
    renderWithI18n(
      <SourceDetailRow
        detail={rwDetail({ extra: { group_name: "akira", group_url: "javascript:alert(1)" } })}
      />,
    );
    expect(screen.queryByRole("link", { name: "akira" })).toBeNull();
    expect(screen.getByText("akira")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Source: Ransomware.live" })).toBeInTheDocument();
  });

  it("ransomware_live: group first-seen year shown on the group line (fix-B3 B-1)", () => {
    renderWithI18n(
      <SourceDetailRow
        detail={rwDetail({ extra: { group_name: "akira", group_first_seen: "2022-03-01T00:00:00Z" } })}
      />,
    );
    expect(screen.getByText(/First seen 2022/)).toBeInTheDocument();
  });

  it("ransomware_live without any group fields: attribution line still renders (fix-B3 B-2)", () => {
    renderWithI18n(<SourceDetailRow detail={rwDetail({ extra: { port: 80 } })} />);
    expect(screen.getByRole("link", { name: "Source: Ransomware.live" })).toBeInTheDocument();
    expect(screen.queryByText(/Group:/)).toBeNull();
  });

  it("non-ransomware_live source with the same extra keys: no group line, fold lists them (#1017)", () => {
    renderWithI18n(
      <SourceDetailRow
        detail={rwDetail({ source: "otx", extra: { group_name: "akira", group_stix_id: "intrusion-set--x" } })}
      />,
    );
    expect(screen.queryByRole("link", { name: "akira" })).toBeNull();
    expect(screen.queryByText("Source: Ransomware.live")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /extra 2 keys/i }));
    const text = document.body.textContent ?? "";
    expect(text).toContain("group_name: ");
    expect(text).toContain("group_stix_id: ");
  });
});

// ── 哈希留档(#1045 H4):判据只能是数据里有没有 extra.retention,不判行型 ──

describe("SourceDetailRow hash retention (#1045)", () => {
  const retainedExtra = {
    retention: { retained: true, first_seen: "2026-10-01 17:39:09",
                 last_listed: "2026-12-11T04:10:00Z", rounds_listed: 412, over_5y: false },
  };
  const retainedRow: ClassificationDetail = { source: "threatfox", verdict: "malicious", reliability: 0.8,
    first_seen: "2026-10-01 17:39:09", extra: retainedExtra };

  it("A1: 留档行出「Retained」徽标,是 span 不可聚焦", () => {
    renderWithI18n(<SourceDetailRow detail={retainedRow} />);
    const badge = screen.getByText("Retained");
    expect(badge).toBeInTheDocument();
    expect(badge.tagName).toBe("SPAN");
  });

  it("A2: 「Last listed」跟在后面,日期取到日(fmtDate slice,不是 ISO 原串)", () => {
    renderWithI18n(<SourceDetailRow detail={retainedRow} />);
    expect(screen.getByText("Last listed: 2026-12-11")).toBeInTheDocument();
    expect(screen.queryByText(/2026-12-11T04:10:00Z/)).not.toBeInTheDocument();
  });

  it("A3: over_5y: false → 没有「Over 5 years」", () => {
    renderWithI18n(<SourceDetailRow detail={retainedRow} />);
    expect(screen.queryByText("Over 5 years")).not.toBeInTheDocument();
  });

  it("A4: over_5y: true → 有「Over 5 years」", () => {
    const d: ClassificationDetail = { ...retainedRow,
      extra: { retention: { ...retainedExtra.retention, over_5y: true } } };
    renderWithI18n(<SourceDetailRow detail={d} />);
    expect(screen.getByText("Over 5 years")).toBeInTheDocument();
  });

  it("A5: 现在的行(没有 extra.retention)三句一个都没有", () => {
    renderWithI18n(<SourceDetailRow detail={{ ...base, extra: { port: 80 } }} />);
    expect(screen.queryByText("Retained")).not.toBeInTheDocument();
    expect(screen.queryByText(/Last listed:/)).not.toBeInTheDocument();
    expect(screen.queryByText("Over 5 years")).not.toBeInTheDocument();
  });

  it("A6: retention 键存在但 retained 不是 true → 不当留档行,键照旧进折叠", () => {
    const d: ClassificationDetail = { ...base,
      extra: { retention: { retained: false, last_listed: "2026-12-11T04:10:00Z", over_5y: true } } };
    renderWithI18n(<SourceDetailRow detail={d} />);
    expect(screen.queryByText("Retained")).not.toBeInTheDocument();
    expect(screen.queryByText(/Last listed:/)).not.toBeInTheDocument();
    expect(screen.queryByText("Over 5 years")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /extra 1 keys/i })).toBeInTheDocument();
  });

  it("A7: retention 键不进通用 extra 折叠(按钮 extra 1 keys,展开无 retention 原始 JSON)", () => {
    const d: ClassificationDetail = { ...base,
      extra: { ...retainedExtra, port: 80 } };
    renderWithI18n(<SourceDetailRow detail={d} />);
    fireEvent.click(screen.getByRole("button", { name: /extra 1 keys/i }));
    const text = document.body.textContent ?? "";
    expect(text).not.toContain("rounds_listed");
    expect(text).not.toContain("retention:");
    expect(text).toContain("port: ");
  });

  it("A8: 行自己的 first_seen 原样照旧显示,不被留档块改写", () => {
    renderWithI18n(<SourceDetailRow detail={retainedRow} />);
    expect(screen.getByText(/first 2026-10-01/)).toBeInTheDocument();
  });

  it("A9: 畸形 retention 不炸:非对象/ null 一句不出;缺 last_listed 只出 Retained", () => {
    const a = renderWithI18n(<SourceDetailRow detail={{ ...base, extra: { retention: "oops" } }} />);
    expect(screen.queryByText("Retained")).not.toBeInTheDocument();
    a.unmount();
    const b = renderWithI18n(<SourceDetailRow detail={{ ...base, extra: { retention: null } }} />);
    expect(screen.queryByText("Retained")).not.toBeInTheDocument();
    b.unmount();
    renderWithI18n(<SourceDetailRow detail={{ ...base,
      extra: { retention: { retained: true } } }} />);
    expect(screen.getByText("Retained")).toBeInTheDocument();
    expect(screen.queryByText(/Last listed:/)).not.toBeInTheDocument();
    expect(screen.queryByText("Over 5 years")).not.toBeInTheDocument();
  });

  it("A10: 顺序 = last_seen 之后 Retained,Over 5 years 在 Retained 之后", () => {
    const d: ClassificationDetail = { ...retainedRow, last_seen: "2026-01-01T00:00:00Z",
      extra: { retention: { ...retainedExtra.retention, over_5y: true } } };
    renderWithI18n(<SourceDetailRow detail={d} />);
    const text = screen.getByText(/last 2026/).closest("div")!.textContent ?? "";
    expect(text.indexOf("Retained")).toBeGreaterThan(text.indexOf("last 2026"));
    expect(text.indexOf("Over 5 years")).toBeGreaterThan(text.indexOf("Retained"));
  });
});

describe("locale copy: hash retention (#1045)", () => {
  it("B1: zh-CN 三句原文", () => {
    expect(translate("zh-CN", "hashConclusion.retained")).toBe("留档");
    expect(translate("zh-CN", "hashConclusion.lastListed", { date: "2026-12-11" }))
      .toBe("最近一次被列出:2026-12-11");
    expect(translate("zh-CN", "hashConclusion.overFiveYears")).toBe("超过 5 年");
  });

  it("B2: en 三句原文", () => {
    expect(translate("en", "hashConclusion.retained")).toBe("Retained");
    expect(translate("en", "hashConclusion.lastListed", { date: "2026-12-11" }))
      .toBe("Last listed: 2026-12-11");
    expect(translate("en", "hashConclusion.overFiveYears")).toBe("Over 5 years");
  });

  it("B3: H0 五句没被改(notFoundNote 原文)", () => {
    expect(translate("zh-CN", "hashConclusion.notFoundNote"))
      .toBe("没有情报源列过它，不等于它是干净的");
  });
});
