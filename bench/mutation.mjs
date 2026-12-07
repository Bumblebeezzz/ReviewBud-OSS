import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const cases = [
  ["ignore-subject-digest", "src/evaluate.mjs", "if (report.subject !== policy.subject) return report;",
    "if (false) return report;", "artifact, run and policy changes"],
  ["skip-negative-control", "src/evaluate.mjs", "const controlRejected = !matches(stateFrom(controlBytes), check);",
    "const controlRejected = false;", "verifies two actual fields"],
  ["skip-signature-check", "src/attest.mjs", "signature.length !== 64 || !verify(null, pae(type, payload), key, signature)",
    "signature.length !== 64", "edited payloads, wrong envelope types"],
  ["skip-evidence-replay", "src/attest.mjs", "if (!signedReport.equals(encode(report)))",
    "if (false)", "artifact, run and policy changes"],
  ["ignore-role-separation", "src/evaluate.mjs", "if (fingerprint(verifier) === fingerprint(certifier))",
    "if (false)", "wrong roles, same key"],
];

function run(cwd) {
  const result = spawnSync(process.execPath, ["--test", "--test-reporter=tap", "test/verification.test.mjs"], {
    cwd, env: {}, encoding: "utf8", timeout: 5000,
  });
  if (result.error || result.signal) throw new Error("Mutation trial did not complete");
  return result;
}

if (run(process.cwd()).status !== 0) throw new Error("Baseline suite must pass before mutation");
const outcomes = cases.map(([name, file, original, replacement, expectedRed]) => {
  const dir = mkdtempSync(join(tmpdir(), "reviewbud-mutation-"));
  try {
    for (const path of ["src", "examples", "test"]) cpSync(path, join(dir, path), { recursive: true });
    const target = join(dir, file);
    const source = readFileSync(target, "utf8");
    if (source.split(original).length !== 2) throw new Error("Mutation target must occur exactly once");
    writeFileSync(target, source.replace(original, replacement));
    const result = run(dir);
    const killed = result.status === 1 && result.stdout.split("\n")
      .some(line => line.startsWith("not ok ") && line.includes(expectedRed));
    return { name, outcome: killed ? "killed" : "unproven" };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
console.log(JSON.stringify(outcomes, null, 2));
if (outcomes.some(result => result.outcome !== "killed")) process.exitCode = 1;
