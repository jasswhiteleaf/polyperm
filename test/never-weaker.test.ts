import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { compile } from "../src/compile.js";
import { PolicyError } from "../src/policy/load.js";
import { sampleFor } from "../src/match/index.js";
import { pathRuleMatches } from "../src/decide/paths.js";
import { ACTION_STRENGTH, type Domain, type Rule, ruleMatches } from "../src/policy/model.js";
import { type Decision, type Probe, claudeDecide } from "../src/decide/claude.js";

/**
 * Never weaker: whatever the policy, a compiled target never lets through
 * what the policy denies, and never turns an ask into a silent allow.
 *
 * For random team and local policies, every probe (a command, path, host or
 * MCP tool) gets a reference decision from the merged Polyperm rules: deny if
 * any deny rule matches, else ask if any ask rule matches. The decision Claude
 * Code would make from the compiled settings must be at least that strict.
 */

const SHELL = ["git push *", "git *", "git status", "git push --force *", "rm -rf *", "rm *", "npm run *", "npm *", "sudo *", "curl *", "make:*", "*"];
const PATHS = ["*", ".env", ".env.*", "secrets/**", "src/**", "src/secret.ts", "**/*.pem", "docs/", "./tests/**", "/build/**", "~/.ssh/**", "//etc/passwd"];
const HOSTS = ["registry.npmjs.org", "*.github.com", "api.github.com", "github.com", "evil.com", "*"];
const SERVERS = ["github", "my.server"];
const TOOLS = ["get_*", "delete_*", "get_issue", "delete_repo", "*"];

const action = fc.constantFrom("allow" as const, "ask" as const, "deny" as const);
const withWhy = <T extends string>(key: T, values: string[]) =>
  fc.oneof(
    fc.constantFrom(...values),
    fc.record({ [key]: fc.constantFrom(...values), why: fc.constant("because") } as Record<T, fc.Arbitrary<string>>),
  );

function lists(key: string, values: string[]) {
  return fc
    .array(fc.tuple(action, withWhy(key, values)), { maxLength: 6 })
    .map((entries) => {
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
    mcp: fc.dictionary(fc.constantFrom(...SERVERS), lists("tool", TOOLS), { maxKeys: 2 }),
  },
  { requiredKeys: [] },
);

const unmatched = fc.constantFrom("ask", "allow", "deny");
const presets = fc.subarray(["polyperm:safe-default", "polyperm:node-web", "polyperm:ci-headless"], { maxLength: 2 });

const policyArb = fc.record({
  team: sections,
  teamUnmatched: fc.option(unmatched, { nil: undefined }),
  extends: presets,
  local: fc.option(sections, { nil: undefined }),
  localUnmatched: fc.option(unmatched, { nil: undefined }),
});

function samplesFor(r: Rule): Probe[] {
  const kind = r.domain === "shell" ? "shell" : r.domain === "network" ? "host" : r.domain === "mcp" ? "tool" : "path";
  const values = new Set([sampleFor(kind, r.pattern), r.pattern.replace(/^\.\//, "")]);
  const out: Probe[] = [];
  for (const value of values) {
    out.push({ domain: r.domain, value, ...(r.server ? { server: r.server } : {}) });
    // Same value in the sibling file domain, so read rules meet write probes.
    if (r.domain === "files.read") out.push({ domain: "files.write", value });
    if (r.domain === "files.write") out.push({ domain: "files.read", value });
  }
  return out;
}

/** Raise with NEVER_WEAKER_RUNS=5000 for a deeper search. */
const RUNS = Number(process.env.NEVER_WEAKER_RUNS ?? 300);

const STRICTNESS: Record<Decision, number> = { unmatched: -1, allow: 0, ask: 1, deny: 2 };

describe("never weaker (Claude Code target)", () => {
  it("a deny never compiles to an allow, and an ask never becomes a silent allow", () => {
    fc.assert(
      fc.property(policyArb, (p) => {
        const dir = mkdtempSync(join(tmpdir(), "polyperm-prop-"));
        const team: Record<string, unknown> = { version: 1, targets: ["claude"], ...p.team };
        if (p.extends.length) team.extends = p.extends;
        if (p.teamUnmatched) team.unmatched = p.teamUnmatched;
        writeFileSync(join(dir, "polyperm.yaml"), stringify(team));
        if (p.local || p.localUnmatched) {
          const local: Record<string, unknown> = { ...p.local };
          if (p.localUnmatched) local.unmatched = p.localUnmatched;
          writeFileSync(join(dir, "polyperm.local.yaml"), stringify(local));
        }

        let result: ReturnType<typeof compile>;
        try {
          result = compile({ root: dir });
        } catch (e) {
          // Contradictory policies are refused outright, which is never weaker.
          if (e instanceof PolicyError) return;
          throw e;
        }
        expect(result.blockers).toEqual([]);
        const settings = JSON.parse(result.files[0]!.text) as {
          permissions: { allow: string[]; ask: string[]; deny: string[]; defaultMode?: string };
          sandbox?: { enabled: boolean; autoAllowBashIfSandboxed: boolean };
        };
        const perms = settings.permissions;

        // No native rule is in two lists.
        for (const r of perms.allow) {
          expect(perms.deny).not.toContain(r);
          expect(perms.ask).not.toContain(r);
        }

        // Network deny "*" is a catch-all, not a rule that matches every host.
        const isCatchAll = (r: Rule) => r.domain === "network" && r.pattern === "*" && r.action !== "allow";
        const restrictive = result.policy.rules.filter((r) => r.action !== "allow" && !isCatchAll(r));
        const probes = result.policy.rules.flatMap(samplesFor);
        for (const probe of probes) {
          const matching = restrictive.filter(
            (r) => r.domain === probe.domain && (r.server ?? "") === (probe.server ?? "") && (r.domain.startsWith("files.") ? pathRuleMatches(r.pattern, probe.value) : ruleMatches(r, probe.value)),
          );
          if (!matching.length) continue;
          const want = Math.max(...matching.map((r) => ACTION_STRENGTH[r.action]));
          const got = claudeDecide(perms, probe);
          expect(STRICTNESS[got], `${probe.domain} ${probe.server ?? ""} "${probe.value}": policy says ${want === 2 ? "deny" : "ask"}, Claude Code would ${got}`).toBeGreaterThanOrEqual(want);
        }

        // Every local allow that survived the merge doesn't overlap a stricter team rule.
        for (const r of result.policy.rules.filter((x) => x.local && x.action === "allow")) {
          const team = result.policy.rules.filter((x) => !x.local && ACTION_STRENGTH[x.action] > 0);
          for (const t of team) {
            if (t.domain !== r.domain || (t.server ?? "") !== (r.server ?? "")) continue;
            expect(ruleMatches(t, sampleFor(r.domain === "shell" ? "shell" : r.domain === "network" ? "host" : r.domain === "mcp" ? "tool" : "path", r.pattern))).toBe(false);
          }
        }

        // Network deny "*" turns the sandbox on, without auto-allowing commands.
        if (result.policy.rules.some((r) => r.domain === "network" && r.action === "deny" && r.pattern === "*")) {
          expect(settings.sandbox).toEqual({ enabled: true, autoAllowBashIfSandboxed: false });
          expect(perms.allow).not.toContain("WebFetch(domain:*)");
        }

        // unmatched: deny always starts Claude Code in dontAsk.
        if (result.policy.unmatched === "deny") expect(perms.defaultMode).toBe("dontAsk");
        // A local file never loosens unmatched.
        if (p.teamUnmatched || p.extends.length) {
          const teamOnly = compile({ root: dir, local: false });
          expect(ACTION_STRENGTH[result.policy.unmatched]).toBeGreaterThanOrEqual(ACTION_STRENGTH[teamOnly.policy.unmatched]);
        }
        // Never writes bypassPermissions on its own.
        expect(perms.defaultMode).not.toBe("bypassPermissions");
      }),
      { numRuns: RUNS },
    );
  }, 120_000);

  it("a team deny survives any local file", () => {
    fc.assert(
      fc.property(fc.constantFrom(...SHELL), sections, (denied, local) => {
        const dir = mkdtempSync(join(tmpdir(), "polyperm-prop-"));
        writeFileSync(join(dir, "polyperm.yaml"), stringify({ version: 1, targets: ["claude"], shell: { deny: [denied] } }));
        writeFileSync(join(dir, "polyperm.local.yaml"), stringify(local));
        const result = compile({ root: dir });
        const perms = JSON.parse(result.files[0]!.text).permissions;
        const probe: Probe = { domain: "shell" as Domain, value: sampleFor("shell", denied) };
        expect(claudeDecide(perms, probe)).toBe("deny");
        expect(perms.deny).toContain(`Bash(${denied.endsWith(":*") ? `${denied.slice(0, -2)} *` : denied})`);
      }),
      { numRuns: Math.ceil(RUNS / 2) },
    );
  }, 120_000);
});
