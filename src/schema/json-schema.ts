import { z } from "zod";
import { PolicyFile } from "./policy.js";

export const SCHEMA_ID =
  "https://raw.githubusercontent.com/jasswhiteleaf/polyperm/main/schema/polyperm.schema.json";

/** JSON Schema for polyperm.yaml, for editor autocomplete. */
export function policyJsonSchema(): Record<string, unknown> {
  const schema = z.toJSONSchema(PolicyFile, { target: "draft-2020-12" }) as Record<string, unknown>;
  return { $id: SCHEMA_ID, title: "Polyperm policy", ...schema };
}
