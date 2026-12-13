import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { policyJsonSchema } from "../src/schema/json-schema.js";

const out = fileURLToPath(new URL("../schema/polyperm.schema.json", import.meta.url));
const text = `${JSON.stringify(policyJsonSchema(), null, 2)}\n`;

if (process.argv.includes("--check")) {
  let current = "";
  try {
    current = readFileSync(out, "utf8");
  } catch {}
  if (current !== text) {
    console.error("schema/polyperm.schema.json is out of date. Run `npm run schema` and commit the result.");
    process.exit(1);
  }
  console.log("schema/polyperm.schema.json is up to date.");
} else {
  writeFileSync(out, text);
  console.log("wrote schema/polyperm.schema.json");
}
