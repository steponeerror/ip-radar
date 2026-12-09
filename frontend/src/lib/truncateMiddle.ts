// 首列中间省略(#678 F1a 评审 P2):域名/URL/哈希的区分部分常在末尾,
// 尾部省略(CSS truncate)会让不同键看起来一样;保留头尾、中段出省略号。
// title 通道仍给完整原串(ResultTable 非 IP 行首列),原始输入可回看。
export function truncateMiddle(s: string, max: number): string {
  if (max < 1) return "";
  if (s.length <= max) return s;
  const keep = max - 1; // 1 字留给省略号
  const head = Math.ceil(keep / 2);
  const tail = keep - head;
  return s.slice(0, head) + "…" + (tail > 0 ? s.slice(-tail) : "");
}
