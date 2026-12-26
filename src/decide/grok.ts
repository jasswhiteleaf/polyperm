import { hostMatches } from "../match/index.js";
import type { GrokCompileResult } from "../targets/grok/compile.js";
import type { WindowCompileResult } from "../targets/grok/window.js";
import type { Decision } from "./claude.js";

/**
 * A small model of how Grok Build decides, following its user guide and the
 * behaviour tested on 1.0.116 (scripts/verify-grok-build checks the same
 * behaviour against the real binary). Used by
 * `polyperm test` and the never-weaker property test.
 */

/** Glob to regex. `*` crosses "/" in command, tool and URL rules, not in paths. */
function glob(pattern: string, isPath: boolean): RegExp {
  let re = "";
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i]!;
    if (c === "[") {
      const end = pattern.indexOf("]", i + 2);
      if (end === -1) throw new Error(`Unclosed class in ${pattern}`);
      re += `[${pattern.slice(i + 1, end).replace(/[\\[\]^]/g, "\\$&")}]`;
      i = end;
    } else if (c === "*" && isPath && pattern[i + 1] === "*") {
      const segment = (i === 0 || pattern[i - 1] === "/") && (i + 2 === pattern.length || pattern[i + 2] === "/");
      if (!segment) throw new Error(`Grok doesn't compile a "**" inside a segment: ${pattern}`);
      re += pattern[i + 2] === "/" ? "(?:.*/)?" : ".*";
      i += pattern[i + 2] === "/" ? 2 : 1;
    } else if (c === "*") re += isPath ? "[^/]*" : ".*";
    else if (c === "?") re += isPath ? "[^/]" : ".";
    else {
      if (isPath && (c === "{" || c === "$")) throw new Error(`Grok reads "${c}" its own way: ${pattern}`);
      re += c.replace(/[.+^${}()|\]\\]/g, "\\$&");
    }
  }
  return new RegExp(`^${re}$`, "s");
}

export interface GrokProbe {
  tool: "Bash" | "Read" | "Edit" | "WebFetch" | "MCPTool";
  /** Command, absolute or `~/` path, host, or `server__tool`. */
  value: string;
}

/** The repository every probe path lives in, unless a caller says otherwise. */
export const REPO = "/work/repo";

function matches(rule: string, probe: GrokProbe, root: string): boolean {
  if (rule === probe.tool) return true;
  const m = /^(\w+)\((.*)\)$/s.exec(rule);
  if (!m || m[1] !== probe.tool) return false;
  const spec = m[2]!;
  if (probe.tool === "Bash") return glob(spec, false).test(probe.value) || (!/[*?[]/.test(spec) && probe.value.startsWith(spec));
  if (probe.tool === "MCPTool") return glob(spec, false).test(probe.value);
  if (probe.tool === "WebFetch") {
    if (spec.startsWith("domain:")) {
      const domain = spec.slice(7).replace(/^www\.(?=.*\.)/, "");
      return probe.value === domain || probe.value.endsWith(`.${domain}`);
    }
    return glob(spec, false).test(`https://${probe.value}/`);
  }
  // Paths: "./x" is anchored at the repository, "**/x" matches anywhere.
  if (spec.startsWith("./")) return probe.value.startsWith(`${root}/`) && glob(spec.slice(2), true).test(probe.value.slice(root.length + 1));
  return glob(spec, true).test(probe.value.replace(/^(?=[^/~])/, "/"));
}

export function grokDecide(result: Pick<GrokCompileResult, "permission">, probe: GrokProbe, root = REPO): Decision {
  for (const action of ["deny", "ask", "allow"] as const) {
    if (result.permission[action].some((r) => matches(r, probe, root))) return action;
  }
  return "unmatched";
}

/** Can a sandboxed command reach this host? */
export function grokHostReachable(result: GrokCompileResult, host: string): boolean {
  const n = result.profile?.network;
  if (!n) return true;
  const hit = (list: string[]) => list.some((p) => hostMatches(p, host) || (p.startsWith("*.") && host === p.slice(2)));
  if (hit(n.deny)) return false;
  return hit(n.allow) || n.default === "allow";
}

export function sandboxHides(result: GrokCompileResult, path: string, root = REPO): boolean {
  const rel = path.startsWith(`${root}/`) ? path.slice(root.length + 1) : undefined;
  return (result.profile?.deny ?? []).some((entry) => {
    const e = entry.replace(/\/$/, "");
    const target = /^[/~]/.test(e) ? path : rel;
    // A hidden folder hides everything in it.
    return target !== undefined && (glob(e, true).test(target) || glob(`${e}/**`, true).test(target));
  });
}

/** Would the Agents Window run this without asking? Entries are prefixes on word boundaries. */
export function windowRuns(result: WindowCompileResult, probe: { command: string } | { server: string; tool: string }): boolean {
  if ("command" in probe) return (result.terminalAllowlist ?? []).some((e) => probe.command === e || probe.command.startsWith(`${e} `));
  return (result.mcpAllowlist ?? []).some((e) => {
    const [server, tool] = e.toLowerCase().split(":") as [string, string];
    return server === probe.server.toLowerCase() && glob(tool, false).test(probe.tool.toLowerCase());
  });
}
