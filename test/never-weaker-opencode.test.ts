import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { compile } from "../src/compile.js";
import { sampleFor } from "../src/match/index.js";
import { PolicyError } from "../src/policy/load.js";
import { ACTION_STRENGTH, type Rule, ruleMatches } from "../src/policy/model.js";
import { type OpenCodeAction, type Version, openCodeDecides } from "./helpers/opencode-eval.js";

/**
 * Never weaker, for OpenCode. For random policies, each command, path, host
 * or MCP tool that a deny or ask rule matches gets a decision at least that
 * strict, in OpenCode 1 and 2, unless the gap report says otherwise:
 * "not-possible" rules aren't written, and a "prompt-only" deny asks.
 */

const SHELL = ["git push *", "git *", "git status", "git push --force *", "git * main", "rm -rf *", "npm run *", "sudo *", "curl *", "make:*", "sh", "bash -c *", "7", "a?b *", "curl * | sh", "./x.sh *", "*"];
const PATHS = ["*", "**", ".env", ".env.*", "secrets/**", "secrets/", "secrets/public/**", "src/**", "src/secret.ts", "src/*.ts", "**/*.pem", "docs/", "./tests/**", "/build/**", "a/**/b.txt", "**/x/y", "2026", "7", "~/.ssh/**", "~/.aws/credentials", "//etc/passwd", "C:\\Users\\dev\\key", "*.lock", "f?o"];
const HOSTS = ["registry.npmjs.org", "*.github.com", "api.github.com", "github.com", "evil.com", "*"];
const TOOLS = ["get_*", "delete_*", "get_issue", "delete_repo", "*"];

const action = fc.constantFrom("allow" as const, "ask" as const, "deny" as const);
const lists = (values: string[]) =>
  fc.array(fc.tuple(action, fc.constantFrom(...values)), { maxLength: 6 }).map((entries) => {
    const out: Record<string, string[]> = {};
    for (const [a, v] of entries) (out[a] ??= []).push(v);
    return out;
  });
const policyArb = fc.record({
  team: fc.record(
    {
      shell: lists(SHELL),
      files: fc.record({ read: lists(PATHS), write: lists(PATHS) }, { requiredKeys: [] }),
      network: lists(HOSTS),
      mcp: fc.dictionary(fc.constantFrom("github", "my.server"), lists(TOOLS), { maxKeys: 2 }),
    },
    { requiredKeys: [] },
  ),
  unmatched: fc.option(fc.constantFrom("ask", "allow", "deny"), { nil: undefined }),
  extends: fc.subarray(["polyperm:safe-default", "polyperm:node-web", "polyperm:ci-headless"], { maxLength: 2 }),
  webfetch_hosts: fc.boolean(),
});
const RUNS = Number(process.env.NEVER_WEAKER_RUNS ?? 300);

function samples(r: Rule): string[] {
  if (r.domain === "shell") return [sampleFor("shell", r.pattern), r.pattern.replace(/[: ]\*$/, "")];
  if (r.domain === "network") return [sampleFor("host", r.pattern)];
  if (r.domain === "mcp") return [sampleFor("tool", r.pattern)];
  const at = (deep: string) => r.pattern.replace(/^\.?\/(?!\/)/, "").replace(/\*\*/g, deep).replace(/[*?]/g, "x");
  const files = [at("q"), at("q/r"), r.pattern.replace(/\*\*\//g, "").replace(/^\.?\/(?!\/)/, "").replace(/\*/g, "x")].map((f) => f.replace(/\/$/, ""));
  const all = files.flatMap((f) => [f, `${f}/inner`]);
  // A pattern without a folder in it matches at any depth.
  return r.pattern.replace(/\/$/, "").replace(/^\*\*\//, "").includes("/") || r.pattern.includes("\\") ? all : [...all, ...all.map((f) => `deep/er/${f}`)];
}

describe("never weaker (OpenCode target)", () => {
  it("a deny or ask holds in OpenCode 1 and 2 unless the gap report says it doesn't", () => {
    fc.assert(
      fc.property(policyArb, (p) => {
        const dir = mkdtempSync(join(tmpdir(), "polyperm-opencode-prop-"));
        const team: Record<string, unknown> = { version: 1, targets: ["opencode"], ...p.team, agents: { opencode: { webfetch_hosts: p.webfetch_hosts } } };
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
        const config = JSON.parse(result.files[0]!.text).permission ?? {};
        const { rules, unmatched } = result.policy;
        expect(result.gaps).toHaveLength(rules.length + 1);

        const atLeast = (got: OpenCodeAction, want: OpenCodeAction, what: string) =>
          expect(ACTION_STRENGTH[got], `${what}: policy says ${want}, OpenCode would ${got}\n${JSON.stringify(config, null, 1)}`).toBeGreaterThanOrEqual(ACTION_STRENGTH[want]);

        rules.forEach((r, i) => {
          const level = result.gaps[i]!.level;
          if (r.action === "allow" || level === "not-possible") return;
          for (const value of samples(r)) {
            // "*" under network means the hosts no other rule names.
            if (r.domain === "network" && r.pattern === "*" && rules.some((x) => x.domain === "network" && x.pattern !== "*" && ruleMatches(x, value))) continue;
            for (const version of ["v1", "v2", "v2-subfolder"] as Version[]) {
              const probe = { domain: r.domain, value, ...(r.server ? { server: r.server } : {}) };
              const what = `${version} ${r.domain} "${value}" (rule "${r.pattern}")`;
              atLeast(openCodeDecides(config, probe, version), level === "prompt-only" ? "ask" : r.action, what);
              if (r.domain === "files.read" && r.action === "deny") atLeast(openCodeDecides(config, { domain: "files.write", value }, version), "deny", `edit of ${what}`);
            }
          }
        });

        // What no rule names follows `unmatched`.
        for (const probe of [{ domain: "shell", value: "zz" }, { domain: "files.write", value: "zz/zz" }, { domain: "network", value: "zz.example" }, { domain: "mcp", server: "zz", value: "zz" }] as const) {
          if (rules.some((r) => r.domain === probe.domain && ((r.server ?? probe.domain !== "mcp") && ruleMatches(r, probe.value)))) continue;
          if (probe.domain === "mcp" || !rules.some((r) => r.domain === probe.domain && r.pattern.startsWith("*")))
            atLeast(openCodeDecides(config, probe, "v1"), unmatched, `unmatched ${probe.domain}`);
        }

        // OpenCode's "*" also matches "/", so a path that looks like a host must not loosen anything.
        const web = (value: string) => openCodeDecides(config, { domain: "network", value }, "v2");
        atLeast(web("evil.example/x.github.com"), web("evil.example"), "lookalike URL");
      }),
      { numRuns: RUNS },
    );
  }, 120_000);
});
