/** Marked blocks: the part of a shared file that Polyperm owns. */

export interface Markers {
  start: string;
  end: string;
}

/** Take a marked block out of a file. A half-present block is an error, never a guess. */
export function removeBlock(text: string, { start, end }: Markers): { text: string; error?: string } {
  const lines = text.split("\n");
  const s = lines.findIndex((l) => l.trim() === start);
  if (s === -1) {
    return lines.some((l) => l.trim() === end) ? { text, error: `"${end}" without its start marker` } : { text };
  }
  const e = lines.findIndex((l, i) => i > s && l.trim() === end);
  if (e === -1) return { text, error: `"${start}" without its end marker` };
  return { text: [...lines.slice(0, s), ...lines.slice(e + 1)].join("\n") };
}
