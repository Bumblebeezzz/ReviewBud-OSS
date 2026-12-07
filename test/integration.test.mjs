import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scenario } from "../examples/scenario.mjs";
import { encode, sha256 } from "../src/format.mjs";

function fixture(t) {
  const dir = mkdtempSync(join(realpathSync(tmpdir()), "reviewbud-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const material = scenario();
  const paths = Object.fromEntries(["policy", "state", "verifier", "certifier", "evidence", "certificate"]
    .map(name => [name, join(dir, name)]));
  writeFileSync(paths.policy, encode(material.policy));
  writeFileSync(paths.state, material.state);
  writeFileSync(paths.verifier, material.verifier.privateKey, { mode: 0o600 });
  writeFileSync(paths.certifier, material.certifier.privateKey, { mode: 0o600 });
  return { dir, expectedPolicy: material.policy, ...paths };
}

function cli(...args) {
  return spawnSync(process.execPath, ["src/cli.mjs", ...args], { encoding: "utf8", timeout: 3000, env: {} });
}

function certificate(files) {
  const proof = cli("attest", files.policy, files.state, files.verifier);
  assert.equal(proof.status, 0, proof.stderr);
  writeFileSync(files.evidence, proof.stdout);
  const receipt = cli("certify", files.policy, files.state, files.evidence, files.certifier);
  assert.equal(receipt.status, 0, receipt.stderr);
  writeFileSync(files.certificate, receipt.stdout);
  return receipt.stdout.trim();
}

test("CLI runs end-to-end and distinguishes failed, unknown and proven", t => {
  const files = fixture(t);
  certificate(files);
  const inspected = cli("inspect", files.policy, files.certificate);
  assert.equal(inspected.status, 0, inspected.stderr);
  assert.equal(JSON.parse(inspected.stdout).verdict, "proven");

  const wrong = encode({ passing: true, published: false, units: 7 });
  writeFileSync(files.state, wrong);
  assert.equal(cli("evaluate", files.policy, files.state).status, 2);
  const adjusted = { ...files.expectedPolicy, subject: sha256(wrong) };
  writeFileSync(files.policy, encode(adjusted));
  assert.equal(cli("evaluate", files.policy, files.state).status, 1);
  const link = join(files.dir, "link");
  symlinkSync(files.state, link);
  assert.equal(cli("evaluate", files.policy, link).status, 2);
});

test("MCP negotiates stdio, accepts a trusted certificate and keeps invalid calls read-only", async t => {
  const files = fixture(t);
  const valid = certificate(files);
  const altered = JSON.stringify({ ...JSON.parse(valid), payload: "e30=" });
  const message = (id, method, params) => JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n";
  const call = (id, certificate, extra) => message(id, "tools/call", {
    name: "inspect_certificate", arguments: { certificate, ...extra },
  });

  const server = spawn(process.execPath, ["src/mcp.mjs", files.policy], { stdio: ["pipe", "pipe", "pipe"], env: {} });
  t.after(() => server.kill());
  let stdout = "";
  let stderr = "";
  server.stdout.on("data", chunk => { stdout += chunk; });
  server.stderr.on("data", chunk => { stderr += chunk; });
  const closed = new Promise(resolve => server.once("close", resolve));
  const initialize = message(1, "initialize", { protocolVersion: "2025-11-25" });
  server.stdin.write(initialize.slice(0, 20));
  server.stdin.end(initialize.slice(20)
    + message(undefined, "notifications/initialized")
    + message(2, "tools/list")
    + call(3, valid)
    + call(4, altered)
    + call(5, valid, { path: files.verifier }));
  assert.equal(await closed, 0, stderr);
  const results = stdout.trim().split("\n").map(line => JSON.parse(line));
  assert.equal(results.length, 5);
  assert.equal(results[0].result.protocolVersion, "2025-11-25");
  assert.deepEqual(results[1].result.tools.map(tool => tool.name), ["inspect_certificate"]);
  assert.equal(JSON.parse(results[2].result.content[0].text).verdict, "proven");
  assert.equal(results[3].result.isError, true);
  assert.equal(results[4].error.code, -32602);
});

test("MCP rejects an over-budget frame", t => {
  const files = fixture(t);
  const result = spawnSync(process.execPath, ["src/mcp.mjs", files.policy], {
    input: "a".repeat(65537), timeout: 3000, env: {},
  });
  assert.equal(result.status, 2);
  assert.equal(result.stdout.length, 0);
});

test("macOS local verifier isolation blocks synthetic read, write, child and network probes", {
  skip: process.platform !== "darwin",
  timeout: 5000,
}, async t => {
  const files = fixture(t);
  const profile = "(version 1) (allow default) (deny network*) (deny file-write*) (deny process-fork)";
  const nodeFlags = ["--permission", `--allow-fs-read=${realpathSync("src")}`, `--allow-fs-read=${files.policy}`];
  const check = spawnSync("/usr/bin/sandbox-exec", ["-p", profile, process.execPath, ...nodeFlags,
    "src/cli.mjs", "evaluate", files.policy], {
    input: encode({ published: true, units: 7 }), env: {}, timeout: 3000,
  });
  assert.equal(check.status, 0, String(check.stderr));
  assert.equal(JSON.parse(check.stdout).verdict, "proven");

  const listener = createServer(socket => socket.end());
  await new Promise(resolve => listener.listen(0, "127.0.0.1", resolve));
  t.after(() => listener.close());
  const script = `
    const fs = require("node:fs");
    const cp = require("node:child_process");
    const net = require("node:net");
    const blocked = action => { try { return Boolean(action()?.error); } catch { return true; } };
    const results = {
      read: blocked(() => fs.readFileSync(process.argv[1])),
      write: blocked(() => fs.writeFileSync(process.argv[2], "test")),
      child: blocked(() => cp.spawnSync(process.execPath, ["-v"])),
    };
    net.connect(Number(process.argv[3]), "127.0.0.1")
      .on("error", e => console.log(JSON.stringify({ ...results, network: ["EACCES", "EPERM"].includes(e.code) })))
      .on("connect", () => { process.exitCode = 1; });
  `;
  const probes = spawnSync("/usr/bin/sandbox-exec", ["-p", profile, process.execPath, ...nodeFlags,
    "-e", script, files.verifier, join(files.dir, "outside"), String(listener.address().port)], {
    env: {}, timeout: 3000,
  });
  assert.equal(probes.status, 0, String(probes.stderr));
  assert.deepEqual(JSON.parse(probes.stdout), { read: true, write: true, child: true, network: true });
});
