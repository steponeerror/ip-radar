// Lazy-loaded simplified→traditional Chinese converter (opencc-js).
// The dictionary is dynamically imported only when zh-TW is first selected,
// so it lands in a separate Vite chunk and stays out of the main bundle.
// We only ever use cn→tw, so we import the cn2t subset entry
// (opencc-js/cn2t) instead of the full package: it drops the t2cn
// dictionaries from the chunk (measured chunk 491,870 → 449,682 B gzip).
// Conversion output is byte-identical: opencc-js 1.4.1 ships the same
// Locale cn→t presets in both entries.
let converter: ((s: string) => string) | null = null;
let loadPromise: Promise<void> | null = null;
const cache = new Map<string, string>();

export async function ensureOpenCC(): Promise<void> {
  if (converter) return;
  if (!loadPromise) {
    loadPromise = (async () => {
      const mod = await import("opencc-js/cn2t");
      converter = mod.Converter({ from: "cn", to: "tw" });
    })();
  }
  return loadPromise;
}

export function toTraditional(s: string): string {
  if (!converter) return s; // not ready yet — caller re-renders after ensureOpenCC resolves
  const hit = cache.get(s);
  if (hit !== undefined) return hit;
  const out = converter(s);
  cache.set(s, out);
  return out;
}
