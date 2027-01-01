import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { AGENT_NAMES } from "./explain/index.js";
import { LOCAL_POLICY_FILE, POLICY_FILE } from "./policy/load.js";
import type { Policy } from "./policy/model.js";

/** `polyperm init`: a first polyperm.yaml from two questions. */

export type InitTarget = Policy["targets"][number];

const AGENTS: { target: InitTarget; label: string; signs: string[] }[] = [
  { target: "claude", label: AGENT_NAMES.claude!, signs: [".claude", "CLAUDE.md"] },
  { target: "codex", label: AGENT_NAMES.codex!, signs: [".codex"] },
  { target: "grok-build", label: `${AGENT_NAMES["grok-build"]} (formerly Cursor)`, signs: [".grok", ".cursor"] },
  { target: "opencode", label: AGENT_NAMES.opencode!, signs: [".opencode", "opencode.json", "opencode.jsonc"] },
];

export const PRESETS = [
  { name: "safe-default", about: "for any repository: secrets, rm -rf, sudo and piped installers are blocked, git push asks" },
  { name: "node-web", about: "safe-default, plus package scripts, read-only git and edits in src, app and tests" },
  { name: "ci-headless", about: "for agents running unattended: whatever isn't allowed is denied" },
] as const;
export type PresetName = (typeof PRESETS)[number]["name"];

export interface InitChoices {
  targets: InitTarget[];
  preset: PresetName;
}

/** What to suggest for this repository. */
export function suggest(root: string): InitChoices {
  const found = AGENTS.filter((a) => a.signs.some((s) => existsSync(join(root, s)))).map((a) => a.target);
  return {
    targets: found.length ? found : ["claude", "codex", "grok-build"],
    preset: existsSync(join(root, "package.json")) ? "node-web" : "safe-default",
  };
}

const split = (text: string) => text.split(/[\s,]+/).filter(Boolean);

/** Agents by number or name. Throws on anything else. */
export function parseTargets(text: string): InitTarget[] {
  const picked = split(text).map((word) => {
    const w = word.toLowerCase();
    const agent = AGENTS[Number(w) - 1] ?? AGENTS.find((a) => a.target === (w === "cursor" ? "grok-build" : w));
    if (!agent) throw new Error(`"${word}" isn't an agent Polyperm knows. Use ${AGENTS.map((a) => a.target).join(", ")}.`);
    return agent.target;
  });
  if (!picked.length) throw new Error("Pick at least one agent.");
  return AGENTS.map((a) => a.target).filter((t) => picked.includes(t));
}

/** A preset by number or name, with or without its `polyperm:` prefix. */
export function parsePreset(text: string): PresetName {
  const w = text.trim().toLowerCase().replace(/^polyperm:/, "");
  const preset = PRESETS[Number(w) - 1] ?? PRESETS.find((p) => p.name === w);
  if (!preset) throw new Error(`"${text.trim()}" isn't a preset. Use ${PRESETS.map((p) => p.name).join(", ")}.`);
  return preset.name;
}

/** Ask both questions. `ask` shows a prompt and returns the line typed. */
export async function askChoices(ask: (prompt: string) => Promise<string>, say: (line: string) => void, start: InitChoices, given: Partial<InitChoices> = {}): Promise<InitChoices> {
  const question = async <T>(prompt: string, fallback: T, parse: (s: string) => T): Promise<T> => {
    for (;;) {
      const line = (await ask(prompt)).trim();
      if (!line) return fallback;
      try {
        return parse(line);
      } catch (e) {
        say((e as Error).message);
      }
    }
  };
  let { targets, preset } = given;
  if (!targets) {
    say("Which agents do you use?");
    AGENTS.forEach((a, i) => say(`  ${i + 1}. ${a.label}`));
    const numbers = start.targets.map((t) => AGENTS.findIndex((a) => a.target === t) + 1).join(",");
    targets = await question(`Numbers, separated by commas [${numbers}]: `, start.targets, parseTargets);
  }
  if (!preset) {
    say("Which preset do you want to start from?");
    PRESETS.forEach((p, i) => say(`  ${i + 1}. ${p.name}: ${p.about}`));
    preset = await question(`Number [${PRESETS.findIndex((p) => p.name === start.preset) + 1}]: `, start.preset, parsePreset);
  }
  return { targets, preset };
}

export function policyText({ targets, preset }: InitChoices): string {
  const example = preset === "ci-headless" ? "" : `#   ask:\n#     - cmd: npm publish *\n#       why: Releases need a person\n`;
  return `# One permission policy for every AI coding agent. Run \`polyperm compile\`
# after you change it, and \`polyperm explain\` to see what each agent enforces.
version: 1
extends: [polyperm:${preset}]
targets: [${targets.join(", ")}]

# Add your own rules below. Deny beats ask beats allow, in every agent.
# shell:
#   allow: [make test]
${example}#   deny:
#     - cmd: terraform apply *
#       why: Goes through CI
`;
}

/** .gitignore with polyperm.local.yaml in it. Undefined when it is there already. */
export function ignoreLocal(existing: string | undefined): string | undefined {
  const text = existing ?? "";
  const lines = text.split(/\r?\n/).map((l) => l.trim());
  // The last line that names the file wins in git, so a later "!" would undo it.
  const last = lines.findLast((l) => l.replace(/^!/, "").replace(/^\//, "") === LOCAL_POLICY_FILE);
  if (last && !last.startsWith("!")) return undefined;
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  return `${text}${text && !text.endsWith("\n") ? eol : ""}${LOCAL_POLICY_FILE}${eol}`;
}

/** Write polyperm.yaml and update .gitignore. Returns the paths written. */
export function writeInit(root: string, choices: InitChoices, force = false): string[] {
  // "wx" fails rather than replace a file that appeared in the meantime.
  writeFileSync(join(root, POLICY_FILE), policyText(choices), { flag: force ? "w" : "wx" });
  const path = join(root, ".gitignore");
  const ignored = ignoreLocal(existsSync(path) ? readFileSync(path, "utf8") : undefined);
  if (ignored === undefined) return [POLICY_FILE];
  writeFileSync(path, ignored);
  return [POLICY_FILE, ".gitignore"];
}
