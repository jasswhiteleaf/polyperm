import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { compile } from "../src/compile.js";
import type { Gap } from "../src/gaps/index.js";
import { sampleFor } from "../src/match/index.js";
import { PolicyError } from "../src/policy/load.js";
import { type Rule, ruleMatches } from "../src/policy/model.js";
import { compileGrok } from "../src/targets/grok/compile.js";
import { compileWindow } from "../src/targets/grok/window.js";
import { type GrokProbe, REPO, grokDecide, grokHostReachable, sandboxHides, windowRuns } from "./helpers/grok-eval.js";

/**
 * Never weaker, for Grok Build. For random policies and random commands,
 * paths, hosts and tools:
 *
 * - What the policy denies, Grok denies; what it asks about, Grok asks about
 *   or denies.
 * - Grok allows nothing the policy doesn't allow, apart from the widening the
 *   report states (`*.d` also allowing `d`).
 * - A denied or asked host is unreachable from the sandbox.
 * - The Agents Window never runs anything a deny or ask rule covers.
 */

const SHELL = ["git push *", "git *", "git status", "git push --force *", "git * main", "rm -rf *", "npm run *", "npm run build", "sudo *", "make:*", "sh", "bash -c *", "*", "node*", "echo [a] {b}", "echo ?", "echo $HOME"];
const PATHS = [".env", ".env.*", "secrets/**", "secrets/", "secrets/public/**", "src/**", "src/secret.ts", "src/**.ts", "**/*.pem", "docs/", "./tests/**", "/build/**", "build/", "~/.ssh/**", "//etc/passwd", "*.lock", "a{b,c}/*.txt", "x[1].txt", "**", "*"];
const HOSTS = ["registry.npmjs.org", "*.github.com", "api.github.com", "github.com", "evil.com", "api-*.github.com", "10.0.0.1", "www.example.com", "*.www.example.com", "*"];
const TOOLS = ["get_*", "delete_*", "get_issue", "*_issue", "delete_repo", "*"];

const PROBES = {
  shell: ["git push origin main", "git push", "git status", "git status --short", "git statusx", "git push --force x", "git merge main", "rm -rf /", "npm run build", "npm run build-and-deploy", "npm run", "sh", "shellcheck x", "nodemon", "echo [a] {b}", "echo a b", "echo ?", "echo x", "echo $HOME", "make", "makeup"],
  path: [".env", "sub/.env", ".env.local", "secrets/a", "secrets/public/b", "src/a.ts", "src/x/y.ts", "src/secret.ts", "k/a.pem", "docs/x", "tests/t", "build/x", "a/build/x", "yarn.lock", "a{b,c}/d.txt", "ab/d.txt", "x[1].txt", "x1.txt", "~/.ssh/id", "//etc/passwd", "//elsewhere/a.pem", "//elsewhere/yarn.lock"],
  host: ["registry.npmjs.org", "github.com", "api.github.com", "api-1.github.com", "evil.com", "x.evil.com", "10.0.0.1", "example.com", "www.example.com", "a.www.example.com", "other.net"],
  tool: ["get_issue", "delete_issue", "delete_repo", "list"],
};

const action = fc.constantFrom("allow" as const, "ask" as const, "deny" as const);
function lists(values: string[]) {
  return fc.array(fc.tuple(action, fc.constantFrom(...values)), { maxLength: 6 }).map((entries) => {
    const out: Record<string, string[]> = {};
    for (const [a, v] of entries) (out[a] ??= []).push(v);
    return out;
  });
}
const policyArb = fc.record({
  team: fc.record(
    {
      shell: lists(SHELL),
      files: fc.record({ read: lists(PATHS), write: lists(PATHS) }, { requiredKeys: [] }),
      network: lists(HOSTS),
      mcp: fc.dictionary(fc.constantFrom("github", "GitHub", "docs"), lists(TOOLS), { maxKeys: 3 }),
    },
    { requiredKeys: [] },
  ),
  unmatched: fc.constantFrom("ask", "allow", "deny"),
  extends: fc.subarray(["polyperm:safe-default", "polyperm:node-web", "polyperm:ci-headless"], { maxLength: 2 }),
});

const RUNS = Number(process.env.NEVER_WEAKER_RUNS ?? 300);
const RANK = { deny: 3, ask: 2, unmatched: 1, allow: 0 };

/** The policy's own answer. A `*` host under deny or ask means "every host not allowed". */
function policyDecision(rules: Rule[], domain: Rule["domain"], value: string, server?: string) {
  const hit = rules.filter((r) => r.domain === domain && r.server === server && pathAware(r, value));
  for (const a of ["deny", "ask", "allow"] as const) {
    if (hit.some((r) => r.action === a && !(domain === "network" && r.pattern === "*" && a !== "allow"))) return a;
  }
  return "unmatched";
}

/** Polyperm's matcher is for repository paths; anchored ones compare as text. */
function pathAware(r: Rule, value: string): boolean {
  if (!r.domain.startsWith("files.")) return ruleMatches(r, value);
  const outside = /^(~\/|\/\/)/;
  if (outside.test(value) !== outside.test(r.pattern)) return false;
  if (!outside.test(value)) return ruleMatches(r, value);
  return ruleMatches({ ...r, pattern: `x/${r.pattern.replace(/^\/\/|^~\//, "")}` }, `x/${value.replace(/^\/\/|^~\//, "")}`);
}

const absolute = (value: string) => (value.startsWith("//") ? value.slice(1) : value.startsWith("~/") ? value : `${REPO}/${value}`);

function gapFor(gaps: Gap[], r: Rule): Gap | undefined {
  return gaps.find((g) => g.rule && g.rule.domain === r.domain && g.rule.action === r.action && g.rule.pattern === r.pattern && (g.rule.server ?? "") === (r.server ?? ""));
}

describe("never weaker (Grok Build target)", () => {
  it("holds every deny and ask, and allows nothing the policy doesn't", () => {
    fc.assert(
      fc.property(policyArb, (p) => {
        const dir = mkdtempSync(join(tmpdir(), "polyperm-grok-prop-"));
        const team: Record<string, unknown> = { version: 1, targets: ["grok-build"], unmatched: p.unmatched, ...p.team };
        if (p.extends.length) team.extends = p.extends;
        writeFileSync(join(dir, "polyperm.yaml"), stringify(team));
        let result: ReturnType<typeof compile>;
        try {
          result = compile({ root: dir });
        } catch (e) {
          if (e instanceof PolicyError) return;
          throw e;
        }
        expect(result.blockers).toEqual([]);
        const { rules } = result.policy;
        const grok = compileGrok(result.policy);
        const win = compileWindow(result.policy);
        for (const r of rules) {
          expect(gapFor(grok.gaps, r), `no gap entry for ${r.domain} ${r.action} ${r.pattern}`).toBeDefined();
          expect(gapFor(win.gaps, r), `no Agents Window entry for ${r.domain} ${r.action} ${r.pattern}`).toBeDefined();
        }

        const check = (want: ReturnType<typeof policyDecision>, probe: GrokProbe, widened = false) => {
          const got = grokDecide(grok, probe);
          const what = `${probe.tool} "${probe.value}": policy says ${want}, Grok says ${got}`;
          if (want === "deny" || want === "ask") expect(RANK[got], what).toBeGreaterThanOrEqual(RANK[want]);
          if (want === "unmatched" && !widened) expect(got, what).not.toBe("allow");
        };
        const own = (d: Rule["domain"], kind: "shell" | "path" | "host") => rules.filter((r) => r.domain === d && !(d === "network" && r.pattern === "*")).map((r) => sampleFor(kind, r.pattern));

        for (const c of [...PROBES.shell, ...own("shell", "shell")]) {
          const want = policyDecision(rules, "shell", c);
          check(want, { tool: "Bash", value: c });
          if (want === "deny" || want === "ask") expect(windowRuns(win, { command: c }), `Agents Window runs "${c}", which the policy says to ${want}`).toBe(false);
        }
        for (const path of PROBES.path) {
          const read = policyDecision(rules, "files.read", path);
          const write = policyDecision(rules, "files.write", path);
          const value = absolute(path);
          check(read === "allow" ? "allow" : read, { tool: "Read", value });
          check(read === "deny" ? "deny" : write, { tool: "Edit", value });
          // The profile holds every read deny it doesn't own up to leaving out.
          const denies = rules.filter((r) => r.domain === "files.read" && r.action === "deny" && pathAware(r, path));
          if (denies.some((r) => gapFor(grok.gaps, r)!.native.some((n) => n.startsWith("sandbox deny")))) expect(sandboxHides(grok, value), `sandbox shows ${path}`).toBe(true);
        }
        const hostRules = rules.filter((r) => r.domain === "network");
        for (const h of [...PROBES.host, ...own("network", "host")]) {
          const want = policyDecision(rules, "network", h);
          const apex = hostRules.some((r) => r.action === "allow" && r.pattern === `*.${h}`);
          check(want, { tool: "WebFetch", value: h }, apex);
          // Grok's proxy refuses every IP address, whatever the table says.
          if ((want === "deny" || want === "ask") && !/^[\d.]+$/.test(h)) expect(grokHostReachable(grok, h), `${want} host ${h} is reachable`).toBe(false);
          const closed = hostRules.some((r) => r.pattern === "*" && r.action !== "allow") || result.policy.unmatched === "deny";
          if (want === "unmatched" && closed && !apex) expect(grokHostReachable(grok, h), `unlisted host ${h} is reachable`).toBe(false);
        }
        for (const server of new Set(rules.filter((r) => r.domain === "mcp").map((r) => r.server!))) {
          for (const tool of PROBES.tool) {
            const want = policyDecision(rules, "mcp", tool, server);
            check(want, { tool: "MCPTool", value: `${server}__${tool}` });
            if (want === "deny" || want === "ask") expect(windowRuns(win, { server, tool }), `Agents Window runs ${server}:${tool}`).toBe(false);
          }
        }
      }),
      { numRuns: RUNS },
    );
  }, 120_000);
});
