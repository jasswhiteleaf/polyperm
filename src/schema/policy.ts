import { z } from "zod";

/**
 * The polyperm.yaml schema. Written in Zod and exported as JSON Schema
 * (see scripts/export-schema.ts) so editors can autocomplete it.
 *
 * Every list takes plain strings or objects with a `why:` reason.
 */

const why = z
  .string()
  .min(1)
  .describe("Why this rule exists. Shown by `polyperm explain` and kept in the lock file.");

const nonEmpty = z.string().trim().min(1);

export const ShellRule = z.union([
  nonEmpty.describe(
    "A shell command pattern, in Claude Code's wording: words up to the first `*` are literal, and a trailing ` *` also matches the bare command.",
  ),
  z.strictObject({ cmd: nonEmpty, why: why.optional() }),
]);
export const PathRule = z.union([
  nonEmpty.describe(
    "A path relative to the repository root, in gitignore syntax. `//` starts an absolute path and `~/` a home path.",
  ),
  z.strictObject({ path: nonEmpty, why: why.optional() }),
]);
export const HostRule = z.union([
  nonEmpty.describe(
    "A host name such as `registry.npmjs.org`, a subdomain wildcard such as `*.github.com`, or `*`. Under deny, `*` means every host that isn't allowed.",
  ),
  z.strictObject({ host: nonEmpty, why: why.optional() }),
]);
export const McpToolRule = z.union([
  nonEmpty.describe(
    "An MCP tool name on this server, such as `get_issue`. `*` is a wildcard, so `get_*` matches every tool starting with `get_`.",
  ),
  z.strictObject({ tool: nonEmpty, why: why.optional() }),
]);

function lists<T extends z.ZodType>(rule: T) {
  return z.strictObject({
    allow: z.array(rule).optional().describe("Run without asking."),
    ask: z.array(rule).optional().describe("Ask a person first."),
    deny: z.array(rule).optional().describe("Never run. Deny beats ask beats allow."),
  });
}

export const Action = z.enum(["allow", "ask", "deny"]);
export type Action = z.infer<typeof Action>;

export const TargetName = z.enum(["claude", "codex", "grok-build", "cursor", "opencode"]);
export type TargetName = z.infer<typeof TargetName>;

export const ClaudeDefaultMode = z.enum([
  "default",
  "manual",
  "acceptEdits",
  "plan",
  "auto",
  "dontAsk",
  "bypassPermissions",
]);

/** Passed through to Claude Code's `permissions` object as-is, except allowPowerShell, which is Polyperm's own. */
export const ClaudeAgentOptions = z.strictObject({
  defaultMode: ClaudeDefaultMode.optional(),
  additionalDirectories: z.array(nonEmpty).optional(),
  disableBypassPermissionsMode: z.literal("disable").optional(),
  disableAutoMode: z.literal("disable").optional(),
  allowPowerShell: z
    .boolean()
    .optional()
    .describe(
      "Shell rules cover Claude Code's Bash tool only, so when the policy has a shell deny or ask rule, Polyperm denies the whole PowerShell tool. Set to true to keep PowerShell on, without those rules covering it. Default: false.",
    ),
});

/**
 * Codex escape hatches. Checked against Codex 0.177.4 on Dec 14, 2026.
 * See docs/agents/codex.md.
 */
export const CodexAgentOptions = z.strictObject({
  sandbox: z
    .enum(["read-only", "workspace-write"])
    .optional()
    .describe(
      "Base for the polyperm permission profile: read-only extends `:read-only`, workspace-write (the default) extends `:workspace`. Full access isn't offered, because it would switch off every file and network rule.",
    ),
  allow_runs_outside_sandbox: z
    .boolean()
    .optional()
    .describe(
      "Write shell.allow rules as Codex `allow` rules. In Codex, `allow` runs the command outside the sandbox without asking, so file and network rules don't apply to it. Off by default.",
    ),
  sandbox_escalation: z
    .boolean()
    .optional()
    .describe(
      "Set to false to stop Codex from asking to rerun a blocked command outside the sandbox (approval_policy granular, sandbox_approval = false). This makes file and network denies hard limits. Default: Codex's own approval policy.",
    ),
  mcp_tool_filters: z
    .boolean()
    .optional()
    .describe(
      "Write enabled_tools / disabled_tools for MCP servers into .codex/config.toml. Turn on only when every MCP server in polyperm.yaml is defined in each user's Codex config: Codex refuses to start if a server has filters but no command or url.",
    ),
  glob_scan_max_depth: z
    .int()
    .min(1)
    .optional()
    .describe("Passed to the profile's filesystem.glob_scan_max_depth, which caps how deep Linux and Windows expand `**` deny globs."),
});
export type CodexAgentOptions = z.infer<typeof CodexAgentOptions>;

/** Grok Build escape hatches. See docs/agents/grok-build.md. */
export const GrokAgentOptions = z.strictObject({
  agents_window: z
    .boolean()
    .optional()
    .describe(
      "Set to false when nobody uses the Agents Window (the former Cursor editor). Polyperm then leaves .cursor/permissions.json alone and out of the report. The Agents Window has no deny rules, so with it on, --strict fails on every deny your team writes. Default: true.",
    ),
});
export type GrokAgentOptions = z.infer<typeof GrokAgentOptions>;

/**
 * OpenCode escape hatches. Checked against OpenCode 1.19.6 and 2.6.7 on
 * Dec 25, 2026. See docs/agents/opencode.md.
 */
export const OpenCodeAgentOptions = z.strictObject({
  webfetch_hosts: z
    .boolean()
    .optional()
    .describe(
      "Write network rules host by host for OpenCode's webfetch tool. Needs OpenCode 2 for everyone: OpenCode 1 refuses to start with it. Off by default, so webfetch gets one setting for every host.",
    ),
});
export type OpenCodeAgentOptions = z.infer<typeof OpenCodeAgentOptions>;

const Sections = {
  shell: lists(ShellRule).optional().describe("Shell commands the agent runs."),
  files: z
    .strictObject({
      read: lists(PathRule).optional(),
      write: lists(PathRule).optional(),
    })
    .optional()
    .describe("File reads and writes by the agent's own file tools."),
  network: lists(HostRule).optional().describe("Hosts the agent may reach."),
  mcp: z
    .record(nonEmpty, lists(McpToolRule))
    .optional()
    .describe("MCP tools, keyed by server name."),
};

const patterns = z.array(nonEmpty);

/**
 * Rules to leave out of the presets this file extends, written exactly as
 * the preset writes them. Only preset rules can be removed: a rule in your
 * own files is yours to edit, and a local file can't remove anything.
 */
export const Removals = z
  .strictObject({
    shell: patterns.optional(),
    files: z.strictObject({ read: patterns.optional(), write: patterns.optional() }).optional(),
    network: patterns.optional(),
    mcp: z.record(nonEmpty, patterns).optional(),
  })
  .describe(
    "Preset rules to leave out, written as the preset writes them, such as `shell: [sh *]`. Applies to presets only, and `compile` lists what was left out.",
  );
export type Removals = z.infer<typeof Removals>;

export const Unmatched = z
  .enum(["ask", "allow", "deny"])
  .describe("What happens to anything no rule covers. Best-effort: each agent's own mode decides in the end.");

export const PolicyFile = z
  .strictObject({
    $schema: z.string().optional(),
    version: z.literal(1).describe("Schema version. Always 1 for now."),
    extends: z
      .array(nonEmpty)
      .optional()
      .describe("Presets such as `polyperm:safe-default`, or relative paths to other policy files. Merged in order, before this file."),
    targets: z.array(TargetName).min(1).optional().describe("Agents to write config for."),
    unmatched: Unmatched.optional(),
    remove: Removals.optional(),
    ...Sections,
    agents: z
      .strictObject({
        claude: ClaudeAgentOptions.optional(),
        codex: CodexAgentOptions.optional(),
        "grok-build": GrokAgentOptions.optional(),
        cursor: GrokAgentOptions.optional().describe("Alias for `grok-build`."),
        opencode: OpenCodeAgentOptions.optional(),
      })
      .optional()
      .describe("Per-agent escape hatches, passed through as-is."),
  })
  .describe("Polyperm policy: one permission policy for every AI coding agent.");
export type PolicyFile = z.infer<typeof PolicyFile>;

/**
 * polyperm.local.yaml: personal additions, git-ignored, merged last.
 * It may add rules and tighten `unmatched`, but it can't pick targets,
 * extend presets or set agent escape hatches.
 */
export const LocalPolicyFile = z.strictObject({
  $schema: z.string().optional(),
  version: z.literal(1).optional(),
  unmatched: Unmatched.optional(),
  ...Sections,
});
export type LocalPolicyFile = z.infer<typeof LocalPolicyFile>;
