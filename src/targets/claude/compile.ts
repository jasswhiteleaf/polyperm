import type { Gap, Level } from "../../gaps/index.js";
import type { Policy, Rule } from "../../policy/model.js";
import type { Action } from "../../schema/policy.js";
import { bashRule, editRule, mcpRule, readRule, webFetchRule } from "./rules.js";

export const CLAUDE_SETTINGS_PATH = ".claude/settings.json";
const TARGET = "claude";

/** What Polyperm owns inside .claude/settings.json. */
export interface ClaudePermissions {
  allow: string[];
  ask: string[];
  deny: string[];
  defaultMode?: string;
  additionalDirectories?: string[];
  disableBypassPermissionsMode?: "disable";
  disableAutoMode?: "disable";
}

export interface ClaudeSandbox {
  enabled: true;
  autoAllowBashIfSandboxed: false;
}

export interface ClaudeCompileResult {
  permissions: ClaudePermissions;
  /** Sandbox keys to set, when network rules need the sandbox. */
  sandbox?: ClaudeSandbox;
  /** The policy keeps the PowerShell tool on, so a bare PowerShell deny in the file goes. */
  allowPowerShell?: true;
  gaps: Gap[];
  notes: string[];
}

/**
 * Plain-English reason a Bash deny or ask rule can be sidestepped, with
 * examples for this rule. Tested on Claude Code 2.1.346: each part of a
 * chain or pipe is checked, and so are /usr/bin/x, env/timeout/nice/xargs
 * wrappers and `bash -c "..."`. `eval`, script files and text piped into a
 * shell are not.
 */
function bashReason(pattern: string, action: "ask" | "deny", powershellOn: boolean): string {
  const reason = bashOnlyReason(pattern, action);
  if (!powershellOn) return reason;
  return `${reason} The rule doesn't cover the PowerShell tool, which agents.claude.allowPowerShell keeps on.`;
}

/** How the rule can be sidestepped inside the Bash tool itself. */
function bashOnlyReason(pattern: string, action: "ask" | "deny"): string {
  const literal = pattern.replace(/ \*$/, "").replace(/\*/g, "...");
  const examples = `eval "${literal}", or a script file that runs it,`;
  return action === "deny"
    ? `Claude Code checks each command in a chain or pipe, but only as written, so ${examples} wouldn't match this rule. Turn on the sandbox for an OS-level limit.`
    : `Claude Code checks each command in a chain or pipe, but only as written, so ${examples} wouldn't trigger this prompt. They still prompt unless an allow rule or the permission mode approves them.`;
}

/**
 * Bash rules don't reach Claude Code's separate PowerShell tool, so a policy
 * with a shell deny or ask rule denies that whole tool. A scoped
 * PowerShell(...) rule would not do: it covers one spelling, and it keeps
 * PowerShell on beside Git Bash, where a Bash deny alone switches it off.
 * Checked against the docs on Dec 25, 2026 and tested on Claude Code 2.1.358
 * (the powershell cases in scripts/verify-claude-code).
 */
export const POWERSHELL_TOOL = "PowerShell";
const POWERSHELL_OFF_NOTE =
  "Polyperm turns Claude Code's PowerShell tool off, because your shell rules cover its Bash tool only. On Windows without Git Bash, that leaves Claude no shell: install Git for Windows, or set agents.claude.allowPowerShell: true to keep PowerShell without these rules.";
const POWERSHELL_ALLOWED_NOTE =
  "agents.claude.allowPowerShell is on, so your shell deny and ask rules don't cover Claude Code's PowerShell tool: a denied command gets Claude Code's usual prompt there, or runs if PowerShell is allowed. Without Git Bash on Windows, PowerShell is Claude's only shell. With Git Bash, a shell deny rule still makes Claude Code turn PowerShell off, unless CLAUDE_CODE_USE_POWERSHELL_TOOL=1 or a PowerShell(...) rule keeps it on.";

const WINDOWS_SANDBOX_NOTE =
  "Windows: Claude Code's sandbox runs on macOS, Linux and WSL2, not on native Windows. There, the limits this report credits to the sandbox don't apply to shell commands. Run Claude Code in WSL2 to get them.";

const FILE_TOOLS_ONLY =
  "Applies to Claude's file tools and to Bash commands that name the file (cat, sed, tee). A script, or a search such as \"grep -r\", can still reach it unless the sandbox is on.";

const FILE_SANDBOXED =
  "Applies to Claude's file tools, and the sandbox applies it to shell commands. A command that Claude retries outside the sandbox, with your approval, isn't covered.";

function gap(rule: Rule, level: Level, native: string[], reason?: string): Gap {
  const { domain, action, pattern, server, source, why } = rule;
  return {
    target: TARGET,
    rule: { domain, action, pattern, source, ...(server ? { server } : {}), ...(why ? { why } : {}) },
    level,
    native,
    ...(reason ? { reason } : {}),
  };
}

/** Compile a merged policy into Claude Code's permissions (and sandbox) settings. */
export function compileClaude(policy: Policy): ClaudeCompileResult {
  const lists: Record<Action, string[]> = { allow: [], ask: [], deny: [] };
  const add = (action: Action, native: string) => {
    if (!lists[action].includes(native)) lists[action].push(native);
  };
  const gaps: Gap[] = [];
  const notes: string[] = [];

  const net = policy.rules.filter((r) => r.domain === "network");
  const denyAllHosts = net.some((r) => r.action === "deny" && r.pattern === "*");
  const sandbox: ClaudeSandbox | undefined = denyAllHosts
    ? { enabled: true, autoAllowBashIfSandboxed: false }
    : undefined;
  const mode = policy.agents.claude?.defaultMode ?? (policy.unmatched === "deny" ? "dontAsk" : undefined);

  const shellLimits = policy.rules.some((r) => r.domain === "shell" && r.action !== "allow");
  const powershellOn = policy.agents.claude?.allowPowerShell === true;

  for (const r of policy.rules) {
    switch (r.domain) {
      case "shell": {
        const native = bashRule(r.pattern);
        add(r.action, native);
        gaps.push(
          r.action === "allow"
            ? gap(r, "enforced", [native])
            : gap(r, "best-effort", [native], bashReason(r.pattern, r.action, powershellOn)),
        );
        break;
      }
      case "files.read": {
        const read = readRule(r.pattern);
        if (r.action === "deny") {
          // A Read deny also blocks Edit and Write, but not NotebookEdit, so
          // add an Edit deny as well: a file you can't read, you can't change.
          const edit = editRule(r.pattern);
          add("deny", read);
          add("deny", edit);
          gaps.push(gap(r, "best-effort", [read, edit], sandbox ? FILE_SANDBOXED : FILE_TOOLS_ONLY));
        } else {
          add(r.action, read);
          gaps.push(
            r.action === "allow" ? gap(r, "enforced", [read]) : gap(r, "best-effort", [read], FILE_TOOLS_ONLY),
          );
        }
        break;
      }
      case "files.write": {
        const edit = editRule(r.pattern);
        add(r.action, edit);
        gaps.push(
          r.action === "allow"
            ? gap(r, "enforced", [edit])
            : gap(r, "best-effort", [edit], sandbox && r.action === "deny" ? FILE_SANDBOXED : FILE_TOOLS_ONLY),
        );
        break;
      }
      case "network": {
        if (r.pattern === "*" && r.action === "deny") {
          // Not WebFetch(domain:*) in deny: deny beats allow, so it would block
          // the allowed hosts too. Turn the sandbox on instead.
          const native = ["sandbox.enabled: true", "sandbox.autoAllowBashIfSandboxed: false"];
          if (mode === "dontAsk") {
            gaps.push(
              gap(r, "best-effort", native,
                "Hosts outside the allow list are refused in dontAsk mode, for WebFetch and for sandboxed commands. Someone who switches mode gets a prompt instead, and commands that run outside the sandbox aren't covered."),
            );
          } else {
            gaps.push(
              gap(r, "prompt-only", native,
                "A repository can't make Claude Code refuse unlisted hosts: sandbox.network.strictAllowlist is honoured only in user or managed settings. Unlisted hosts get a prompt instead. Set unmatched: deny, or strictAllowlist in your user settings, for a hard block."),
            );
          }
          break;
        }
        if (r.pattern === "*" && r.action === "ask") {
          // Unlisted hosts already prompt; a WebFetch ask rule would also
          // override the allowed hosts, since ask beats allow.
          gaps.push(gap(r, "prompt-only", [], "Claude Code already asks before reaching a host that isn't allowed, unless the permission mode approves it."));
          break;
        }
        const native = webFetchRule(r.pattern);
        add(r.action, native);
        if (r.action === "allow") {
          gaps.push(gap(r, "enforced", [native]));
        } else if (r.action === "deny") {
          gaps.push(
            gap(r, "best-effort", [native],
              sandbox
                ? "Blocks WebFetch, and sandboxed commands through the sandbox's denied list. Commands that run outside the sandbox aren't covered."
                : "Blocks Claude's WebFetch tool only. Shell commands such as curl can still reach the host unless the sandbox is on."),
          );
        } else {
          gaps.push(gap(r, "best-effort", [native], "Prompts before WebFetch only. Shell commands reach the host under the shell rules and the sandbox."));
        }
        break;
      }
      case "mcp": {
        const native = mcpRule(r.server!, r.pattern);
        add(r.action, native);
        gaps.push(gap(r, "enforced", [native]));
        break;
      }
    }
  }

  if (shellLimits && !powershellOn) add("deny", POWERSHELL_TOOL);

  // Never weaker: Claude Code evaluates deny, then ask, then allow, so a rule
  // that appears in deny can't be allowed. Still, drop exact duplicates from
  // weaker lists so the file reads the way it behaves.
  lists.ask = lists.ask.filter((x) => !lists.deny.includes(x));
  lists.allow = lists.allow.filter((x) => !lists.deny.includes(x) && !lists.ask.includes(x));

  const permissions: ClaudePermissions = { allow: lists.allow, ask: lists.ask, deny: lists.deny };
  const opts = policy.agents.claude ?? {};
  if (mode) permissions.defaultMode = mode;
  if (opts.additionalDirectories) permissions.additionalDirectories = opts.additionalDirectories;
  if (opts.disableBypassPermissionsMode) permissions.disableBypassPermissionsMode = opts.disableBypassPermissionsMode;
  if (opts.disableAutoMode) permissions.disableAutoMode = opts.disableAutoMode;

  gaps.push(unmatchedGap(policy, mode));

  // Tested on Claude Code 2.1.346: started in a subfolder, it didn't load the
  // repository root's .claude/settings.json, so no rule applied.
  notes.push(
    "Claude Code reads .claude/settings.json from the folder it starts in. Start it from the repository root: started in a subfolder, none of these rules apply.",
  );
  if (shellLimits) notes.push(powershellOn ? POWERSHELL_ALLOWED_NOTE : POWERSHELL_OFF_NOTE);
  if (sandbox) notes.push(WINDOWS_SANDBOX_NOTE);
  if (lists.allow.length || opts.additionalDirectories) {
    notes.push(
      "Claude Code applies a project's allow rules only after you accept its trust dialog for this folder. Deny and ask rules apply right away.",
    );
  }
  return { permissions, ...(sandbox ? { sandbox } : {}), ...(powershellOn ? { allowPowerShell: true } : {}), gaps, notes };
}

function unmatchedGap(policy: Policy, mode: string | undefined): Gap {
  const setting = `unmatched: ${policy.unmatched}`;
  const native = mode ? [`defaultMode: ${mode}`] : [];
  const base = { target: TARGET, setting, native };
  switch (policy.unmatched) {
    case "deny":
      return {
        ...base,
        level: "best-effort",
        reason:
          "dontAsk mode refuses anything not allowed, but it is only the starting mode: anyone can switch modes during a session.",
      };
    case "ask":
      if (mode === "acceptEdits" || mode === "auto") {
        return {
          ...base,
          level: "best-effort",
          reason: `defaultMode ${mode} approves some actions without asking${mode === "acceptEdits" ? " (file edits and simple filesystem commands in the working directory)" : " (a classifier decides instead of a person)"}.`,
        };
      }
      return {
        ...base,
        level: "best-effort",
        reason:
          "Claude Code asks by default, but runs file reads in the working directory and its built-in read-only commands (ls, cat, grep, read-only git) without asking.",
      };
    case "allow":
      return {
        ...base,
        level: "not-possible",
        reason:
          "Polyperm doesn't write bypassPermissions for you. Set agents.claude.defaultMode if you want it; Claude Code keeps asking for anything no rule allows.",
      };
  }
}
