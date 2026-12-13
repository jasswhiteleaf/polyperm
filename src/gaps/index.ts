import type { Rule } from "../policy/model.js";

/**
 * How well an agent enforces one Polyperm rule.
 *
 * - enforced: the agent does what the rule says, within its documented model.
 * - best-effort: the agent applies the rule, but there are documented ways around it.
 * - prompt-only: the agent can't block it; a person is asked instead.
 * - not-possible: the agent has no way to express the rule, so nothing is written.
 */
export type Level = "enforced" | "best-effort" | "prompt-only" | "not-possible";

export const LEVEL_ORDER: Level[] = ["enforced", "best-effort", "prompt-only", "not-possible"];

export interface Gap {
  target: string;
  /** The Polyperm rule, or undefined for policy-wide settings such as `unmatched`. */
  rule?: Pick<Rule, "domain" | "action" | "pattern" | "server" | "source" | "why">;
  /** Label for policy-wide settings, such as "unmatched: deny". */
  setting?: string;
  level: Level;
  reason?: string;
  /** Native rules or settings written for it. */
  native: string[];
}
