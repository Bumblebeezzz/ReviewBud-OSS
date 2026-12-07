import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { scenario } from "./scenario.mjs";
import { encode } from "../src/format.mjs";

const [directory] = process.argv.slice(2);
if (!directory) throw new Error("Pass an existing empty demo directory");
const { state, policy, verifier, certifier } = scenario();
for (const [name, material] of Object.entries({
  "state.json": state,
  "policy.json": encode(policy),
  "verifier.pem": verifier.privateKey,
  "certifier.pem": certifier.privateKey,
})) {
  writeFileSync(join(directory, name), material, { flag: "wx", mode: 0o600 });
}
