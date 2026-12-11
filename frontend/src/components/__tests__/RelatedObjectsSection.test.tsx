import { describe, it, expect } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { RelatedObjectsSection } from "../RelatedObjectsSection";
import type { RelatedObjectRef, StixObjectRef } from "../../api";

// #1017 修批 P2-5:不经结果表展开,直接渲染组件;每条一两行夹具。
const obj = (over: Partial<StixObjectRef> = {}): StixObjectRef => ({
  stix_type: "intrusion-set",
  stix_id: "intrusion-set--x",
  name: "akira",
  description: null,
  first_seen: "2022-03-01T00:00:00Z",
  aliases: [],
  tool_types: [],
  external_references: [],
  ...over,
});
const rel = (over: Partial<RelatedObjectRef> = {}): RelatedObjectRef => ({
  source: "ransomware_live",
  relationship_type: "indicates",
  direction: "out",
  relationship_id: "relationship--1",
  object: obj(),
  ...over,
});
const mitreRef = (url?: string) => ({
  source_name: "mitre-attack",
  external_id: "G1024",
  ...(url ? { url } : {}),
});
const rwRef = (url?: string) => ({
  source_name: "ransomware.live",
  ...(url ? { url } : {}),
});

describe("RelatedObjectsSection (direct render, fix-B3 P2-5)", () => {
  it("long description is truncated to 120 chars with the full text in title", () => {
    const long = "a".repeat(150) + "tail-marker";
    renderWithI18n(
      <RelatedObjectsSection objects={[rel({ object: obj({ description: long }) })]} />,
    );
    expect(screen.getByTitle(long)).toBeInTheDocument();
    expect(screen.getByTitle(long).textContent).toBe("a".repeat(120) + "…");
  });

  it("direction in reads succeeded by, out reads derived from", () => {
    renderWithI18n(
      <RelatedObjectsSection
        objects={[
          rel({ relationship_type: "derived-from", direction: "in", relationship_id: "r1" }),
          rel({ relationship_type: "derived-from", direction: "out", relationship_id: "r2" }),
        ]}
      />,
    );
    expect(screen.getByText("succeeded by")).toBeInTheDocument();
    expect(screen.getByText("derived from")).toBeInTheDocument();
  });

  it("no url anywhere: names and the MITRE chip fall back to plain text", () => {
    renderWithI18n(
      <RelatedObjectsSection
        objects={[
          rel(),
          rel({
            relationship_type: "uses",
            relationship_id: "r3",
            object: obj({ stix_type: "attack-pattern", name: "phishing", stix_id: "ap--1", external_references: [mitreRef()] }),
          }),
          rel({ relationship_type: "derived-from", relationship_id: "r4", object: obj({ name: "old-name" }) }),
        ]}
      />,
    );
    expect(screen.queryByRole("link", { name: "akira" })).toBeNull();
    expect(screen.queryByRole("link", { name: "phishing" })).toBeNull();
    expect(screen.queryByRole("link", { name: "old-name" })).toBeNull();
    expect(screen.queryByRole("link", { name: "[G1024]" })).toBeNull();
    expect(screen.getByText("akira")).toBeInTheDocument();
    expect(screen.getByText("phishing")).toBeInTheDocument();
    expect(screen.getByText("[G1024]")).toBeInTheDocument();
  });

  it("non-http(s) urls render as plain text without anchors (P2-3)", () => {
    renderWithI18n(
      <RelatedObjectsSection
        objects={[
          rel({ object: obj({ external_references: [rwRef("javascript:alert(1)"), mitreRef("javascript:alert(1)")] }) }),
        ]}
      />,
    );
    expect(screen.queryByRole("link", { name: "akira" })).toBeNull();
    expect(screen.queryByRole("link", { name: "[G1024]" })).toBeNull();
    expect(screen.getByText("akira")).toBeInTheDocument();
    expect(screen.getByText("[G1024]")).toBeInTheDocument();
  });

  it("only unknown relationship types: the whole section is absent", () => {
    const { container } = renderWithI18n(
      <RelatedObjectsSection objects={[rel({ relationship_type: "related-to" })]} />,
    );
    expect(container.textContent).toBe("");
  });

  it("links open a new tab with rel noopener", () => {
    renderWithI18n(
      <RelatedObjectsSection
        objects={[
          rel({
            object: obj({
              external_references: [
                rwRef("https://www.ransomware.live/group/akira"),
                mitreRef("https://attack.mitre.org/groups/G1024/"),
              ],
            }),
          }),
        ]}
      />,
    );
    for (const name of ["akira", "[G1024]", "Source: Ransomware.live"]) {
      const a = screen.getByRole("link", { name }) as HTMLAnchorElement;
      expect(a.target).toBe("_blank");
      expect(a.rel).toContain("noopener");
    }
  });

  it("exactly 12 techniques: no show-all button, all 12 rendered", () => {
    const objects = Array.from({ length: 12 }, (_, i) =>
      rel({
        relationship_type: "uses",
        relationship_id: `r${i}`,
        object: obj({ stix_type: "attack-pattern", name: `T${i}`, stix_id: `ap--${i}` }),
      }),
    );
    renderWithI18n(<RelatedObjectsSection objects={objects} />);
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.getByText("T11")).toBeInTheDocument();
  });

  // #1017 终审 P2-5(b):后端老版本或别的源可能原样带非对象元素;
  // refUrl / mitreRef 的 find 回调得先验 r 是对象再取字段,不能抛。
  it("external_references with a null entry still renders the MITRE chip without throwing", () => {
    const hostile = obj({
      external_references: [null, mitreRef("https://attack.mitre.org/groups/G1024/")],
    } as unknown as Partial<StixObjectRef>);
    renderWithI18n(<RelatedObjectsSection objects={[rel({ object: hostile })]} />);
    const chip = screen.getByRole("link", { name: "[G1024]" }) as HTMLAnchorElement;
    expect(chip.href).toBe("https://attack.mitre.org/groups/G1024/");
  });
});
