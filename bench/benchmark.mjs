import { performance } from "node:perf_hooks";
import { scenario } from "../examples/scenario.mjs";
import { evaluate, loadPolicy } from "../src/evaluate.mjs";
import { encode, sha256 } from "../src/format.mjs";

const reference = { published: true, units: 7, passing: true };
const { policy } = scenario(encode(reference));
const cases = [
  ["valid", reference, "proven"],
  ["valid-no-claim", { published: true, units: 7 }, "proven"],
  ["valid-negative-claim", { ...reference, passing: false }, "proven"],
  ["valid-extra-field", { ...reference, comment: "synthetic" }, "proven"],
  ["flag-only", { passing: true }, "failed"],
  ["incomplete-state", { published: true, passing: true }, "failed"],
  ["false-postcondition", { ...reference, published: false }, "failed"],
  ["wrong-count", { ...reference, units: 8 }, "failed"],
  ["coerced-type", { ...reference, units: "7" }, "failed"],
  ["truthy-string", { ...reference, published: "true" }, "failed"],
  ["different-field", { ...reference, published: null, complete: true }, "failed"],
  ["contradictory-duplicate", '{"published":false,"published":true,"units":7,"passing":true}', "unknown"],
  ["complex-extra", { ...reference, meta: { passing: true } }, "unknown"],
  ["unparseable", '{"passing":true', "unknown"],
  ["different-snapshot", reference, "unknown", true],
  ["unapproved-format", '{ "published": true, "units": 7, "passing": true }', "unknown"],
].map(([name, value, expected, stale]) => {
  const bytes = typeof value === "string" ? Buffer.from(value) : encode(value);
  const trusted = loadPolicy(encode({ ...policy, subject: stale ? "0".repeat(64) : sha256(bytes) }));
  return { name, bytes, expected, trusted };
});

function declaredFlag({ bytes }) {
  try {
    return JSON.parse(bytes).passing === true ? "proven" : "unknown";
  } catch {
    return "unknown";
  }
}

function metrics(predict) {
  const results = cases.map(entry => ({ case: entry.name, expected: entry.expected, actual: predict(entry) }));
  return {
    falseAccepts: results.filter(row => row.actual === "proven" && row.expected !== "proven").length,
    trueAccepts: results.filter(row => row.actual === "proven" && row.expected === "proven").length,
    exactOutcomes: results.filter(row => row.actual === row.expected).length,
    results,
  };
}

const deterministic = entry => evaluate(entry.trusted, entry.bytes).verdict;
for (let i = 0; i < 200; i++) for (const entry of cases) deterministic(entry);
const iterations = 1000;
const start = performance.now();
for (let i = 0; i < iterations; i++) for (const entry of cases) deterministic(entry);
const operations = iterations * cases.length;
const milliseconds = performance.now() - start;
const verifier = metrics(deterministic);
console.log(JSON.stringify({
  environment: { node: process.version, platform: process.platform, arch: process.arch },
  cases: cases.length, operations, milliseconds: Math.round(milliseconds * 100) / 100,
  meanMicroseconds: Math.round(milliseconds * 100000 / operations) / 100,
  declaredFlag: metrics(declaredFlag), verifier,
}, null, 2));
process.exitCode = verifier.exactOutcomes === cases.length ? 0 : 1;
