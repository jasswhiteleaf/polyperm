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
import { compileCodex } from "../src/targets/codex/compile.js";
import { codexFsDecision, codexHostReachable, codexMcpDecision, codexShellDecision, probePath } from "./helpers/codex-eval.js";

/**
 * Never weaker, for Codex. For random policies:
 *
 * - No command the policy denies or asks about is ever a Codex `allow`
 *   (which would run it outside the sandbox without asking), whatever the gap
 *   report says.
 * - Every restrictive rule the gap report doesn't mark "not-possible" holds:
 *   denied commands are forbidden, asked ones prompt or are forbidden,
 *   denied paths are blocked, write-denied paths are read-only, denied hosts
 *   are unreachable and denied MCP tools are disabled.
 */

const SHELL = ["git push *", "git *", "git status", "git push --force *", "git * main", "rm -rf *", "rm *", "npm run *", "npm *", "sudo *", "curl *", "make:*", "sh", "bash -c *", "*"];
const PATHS = [".env", ".env.*", "secrets/**", "secrets/", "secrets/public/**", "src/**", "src/secret.ts", "**/*.pem", "docs/", "./tests/**", "/build/**", "build/", "~/.ssh/**", "//etc/passwd", "*.lock"];
const HOSTS = ["registry.npmjs.org", "*.github.com", "api.github.com", "github.com", "evil.com", "*"];
const TOOLS = ["get_*", "delete_*", "get_issue", "delete_repo", "*"];

const action = fc.constantFrom("allow" as const, "ask" as const, "deny" as const);
const withWhy = <T extends string>(key: T, values: string[]) =>
  fc.oneof(
    fc.constantFrom(...values),
    fc.record({ [key]: fc.constantFrom(...values), why: fc.constant("because") } as Record<T, fc.Arbitrary<string>>),
  );
function lists(key: string, values: string[]) {
  return fc.array(fc.tuple(action, withWhy(key, values)), { maxLength: 6 }).map((entries) => {
    const out: Record<string, unknown[]> = {};
    for (const [a, v] of entries) (out[a] ??= []).push(v);
    return out;
  });
}
const sections = fc.record(
  {
    shell: lists("cmd", SHELL),
    files: fc.record({ read: lists("path", PATHS), write: lists("path", PATHS) }, { requiredKeys: [] }),
    network: lists("host", HOSTS),
    mcp: fc.dictionary(fc.constantFrom("github", "docs"), lists("tool", TOOLS), { maxKeys: 2 }),
  },
  { requiredKeys: [] },
);
const codexOpts = fc.record(
  {
    sandbox: fc.constantFrom("read-only", "workspace-write"),
    allow_runs_outside_sandbox: fc.boolean(),
    sandbox_escalation: fc.boolean(),
    mcp_tool_filters: fc.boolean(),
  },
  { requiredKeys: [] },
);
const policyArb = fc.record({
  team: sections,
  unmatched: fc.option(fc.constantFrom("ask", "allow", "deny"), { nil: undefined }),
  extends: fc.subarray(["polyperm:safe-default", "polyperm:node-web", "polyperm:ci-headless"], { maxLength: 2 }),
  codex: codexOpts,
});

const RUNS = Number(process.env.NEVER_WEAKER_RUNS ?? 300);

function samples(r: Rule): string[] {
  const kind = r.domain === "shell" ? "shell" : r.domain === "network" ? "host" : r.domain === "mcp" ? "tool" : "path";
  if (kind === "path" && /^(\/\/|~\/)/.test(r.pattern)) {
    const concrete = r.pattern.replace(/\*\*/g, "a/b").replace(/\*/g, "x");
    return [...new Set([concrete, r.pattern, `${concrete.replace(/\/$/, "")}/inner`])];
  }
  const base = [sampleFor(kind, r.pattern), r.pattern.replace(/^\.\//, "")];
  // A path rule also covers what's inside a matching directory.
  if (kind === "path") base.push(`${sampleFor(kind, r.pattern).replace(/\/$/, "")}/inner`);
  return [...new Set(base)];
}

function gapFor(gaps: Gap[], r: Rule): Gap | undefined {
  return gaps.find(
    (g) => g.rule && g.rule.domain === r.domain && g.rule.action === r.action && g.rule.pattern === r.pattern && (g.rule.server ?? "") === (r.server ?? ""),
  );
}

describe("never weaker (Codex target)", () => {
  it("a deny or ask never becomes a Codex allow, and every rule not marked not-possible holds", () => {
    fc.assert(
      fc.property(policyArb, (p) => {
        const dir = mkdtempSync(join(tmpdir(), "polyperm-codex-prop-"));
        const team: Record<string, unknown> = { version: 1, targets: ["codex"], ...p.team, agents: { codex: p.codex } };
        if (p.extends.length) team.extends = p.extends;
        if (p.unmatched) team.unmatched = p.unmatched;
        writeFileSync(join(dir, "polyperm.yaml"), stringify(team));
        let result: ReturnType<typeof compile>;
        try {
          result = compile({ root: dir });
        } catch (e) {
          if (e instanceof PolicyError) return;
          throw e;
        }
        expect(result.blockers).toEqual([]);
        const codex = compileCodex(result.policy);
        const gaps = codex.gaps;
        const rules = result.policy.rules;
        const restrictive = rules.filter((r) => r.action !== "allow");

        for (const r of restrictive) {
          const level = gapFor(gaps, r)?.level;
          expect(level, `no gap entry for ${r.domain} ${r.action} ${r.pattern}`).toBeDefined();
          for (const value of samples(r)) {
            if (r.domain === "shell") {
              // Every rule that matches this command, as the policy sees it.
              const policyDeny = restrictive.some((x) => x.domain === "shell" && x.action === "deny" && ruleMatches(x, value));
              const d = codexShellDecision(codex.rules, value);
              expect(d, `"${value}" is ${r.action} in the policy but a Codex allow`).not.toBe("allow");
              if (level === "not-possible") continue;
              if (r.action === "deny") expect(d, `deny "${r.pattern}" for "${value}"`).toBe("forbidden");
              else expect(["prompt", "forbidden"], `ask "${r.pattern}" for "${value}"`).toContain(d);
              if (policyDeny && gapFor(gaps, restrictive.find((x) => x.domain === "shell" && x.action === "deny" && ruleMatches(x, value))!)?.level !== "not-possible") {
                expect(d).toBe("forbidden");
              }
            } else if (r.domain === "files.read" || r.domain === "files.write") {
              if (level === "not-possible") continue;
              const d = codexFsDecision(codex, probePath(value));
              if (r.domain === "files.read") expect(d, `${r.action} read "${r.pattern}" at "${value}"`).toBe("deny");
              else expect(["read", "deny"], `${r.action} write "${r.pattern}" at "${value}"`).toContain(d);
            } else if (r.domain === "network") {
              if (level === "not-possible" || r.pattern === "*") continue;
              expect(codexHostReachable(codex, value), `${r.action} host "${value}"`).toBe(false);
            } else if (r.domain === "mcp") {
              if (level === "not-possible" || level === "prompt-only") continue;
              const d = codexMcpDecision(codex, r.server!, value);
              if (r.action === "deny") expect(d).toBe("deny");
              else expect(["deny", "prompt"]).toContain(d);
            }
          }
        }

        // A denied host is never reachable, even through "*" = "allow".
        const denyAll = rules.some((r) => r.domain === "network" && r.action === "deny" && r.pattern === "*");
        if (denyAll || result.policy.unmatched === "deny") expect(codex.profile.network?.domains["*"]).toBeUndefined();

        // Allow rules outside the sandbox are only written on request.
        if (!p.codex.allow_runs_outside_sandbox) expect(codex.rules.some((x) => x.decision === "allow")).toBe(false);
        // No sandbox escalation means the granular approval policy is set.
        expect(!!codex.approvalPolicy).toBe(p.codex.sandbox_escalation === false);
        // MCP filters only on request.
        if (!p.codex.mcp_tool_filters) expect(codex.mcpServers).toEqual({});
      }),
      { numRuns: RUNS },
    );
  }, 120_000);
});
