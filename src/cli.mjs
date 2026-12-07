#!/usr/bin/env node
import { attest, certify, inspectCertificate } from "./attest.mjs";
import { evaluate, loadPolicy } from "./evaluate.mjs";
import { encode, MAX_BYTES, readBounded } from "./format.mjs";

const usage = `Usage:
  reviewbud-oss evaluate POLICY [STATE]
  reviewbud-oss attest POLICY STATE VERIFIER_PRIVATE_KEY
  reviewbud-oss certify POLICY STATE EVIDENCE CERTIFIER_PRIVATE_KEY
  reviewbud-oss inspect POLICY CERTIFICATE

evaluate reads STATE from stdin when omitted. Exit 0 means proven for evaluate
and attest, 1 means failed, and 2 means unknown or an error. attest emits a
signed envelope for all three verdicts. Other commands use 0 for success.`;

function print(value) {
  process.stdout.write(encode(value));
  process.stdout.write("\n");
}

async function stdin() {
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > MAX_BYTES) throw new Error("Input exceeds 64 KiB");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}

async function main([command, ...args]) {
  if (!command || ["-h", "--help"].includes(command)) {
    process.stdout.write(usage + "\n");
    return 0;
  }
  const arities = { evaluate: [1, 2], attest: [3], certify: [4], inspect: [2] };
  if (!Object.hasOwn(arities, command) || !arities[command].includes(args.length)) {
    throw new Error("Invalid command or arguments. Run with --help");
  }
  const [policy, ...inputs] = args.map(readBounded);
  switch (command) {
    case "evaluate": {
      const report = evaluate(loadPolicy(policy), inputs[0] ?? await stdin());
      print(report);
      return ["proven", "failed", "unknown"].indexOf(report.verdict);
    }
    case "attest": {
      const { report, envelope } = attest(policy, ...inputs);
      print(envelope);
      return ["proven", "failed", "unknown"].indexOf(report.verdict);
    }
    case "certify":
      print(certify(policy, ...inputs));
      return 0;
    case "inspect":
      print(inspectCertificate(policy, ...inputs));
      return 0;
  }
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (error) {
  // Avoid including parser excerpts, filesystem paths or key material.
  const message = error instanceof SyntaxError ? "Invalid JSON" : error.code ? "Input or cryptographic key rejected" : error.message;
  process.stderr.write(`reviewbud-oss: ${message}\n`);
  process.exitCode = 2;
}
