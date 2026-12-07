import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { scenario } from "../examples/scenario.mjs";
import { attest, certify, inspectCertificate } from "../src/attest.mjs";
import { evaluate, loadPolicy } from "../src/evaluate.mjs";
import { decode, encode, MAX_BYTES, sha256 } from "../src/format.mjs";

function proofFor(state) {
  const { policy, verifier, certifier } = scenario(state);
  const bytes = encode(policy);
  return { bytes, policy, verifier, certifier, proof: attest(bytes, state, verifier.privateKey) };
}

test("verifies two actual fields and kills distinct single-field negative controls", () => {
  const { state } = scenario();
  const { bytes, certifier, proof } = proofFor(state);
  assert.equal(proof.report.verdict, "proven");
  assert.deepEqual(proof.report.checks.map(check => check.controlDigest), [
    sha256(encode({ published: false, units: 7 })),
    sha256(encode({ published: true, units: 8 })),
  ]);
  const evidence = encode(proof.envelope);
  const receipt = inspectCertificate(bytes, encode(certify(bytes, state, evidence, certifier.privateKey)));
  assert.equal(receipt.evidence, sha256(evidence));
  assert.equal(receipt.subject, sha256(state));
});

test("words and flags from the producer cannot substitute for measured state", () => {
  for (const [state, expected] of [
    [{ passing: true }, "failed"],
    [{ published: "true", units: 7, passing: true }, "failed"],
    [{ published: false, units: 7, passing: true }, "failed"],
    [{ published: true, units: 7, passing: false }, "proven"],
  ]) {
    const { proof } = proofFor(encode(state));
    assert.equal(proof.report.verdict, expected);
  }
});

test("malformed or ambiguous candidate state stays unknown", () => {
  for (const candidate of [
    Buffer.from('{"published":false,"published":true,"units":7}'),
    Buffer.from('{"published":true,"units":7.0}'),
    Buffer.from('{"published":true,"units":7,"extra":-0}'),
    Buffer.from('{"published":true,"units":7,"extra":{}}'),
    Buffer.from([0xff]),
    Buffer.from('{"published":true,"units":7,"units2\\n":1}'),
  ]) {
    const { proof } = proofFor(candidate);
    assert.equal(proof.report.verdict, "unknown");
  }
  assert.throws(() => decode(Buffer.alloc(65537)), /exceeds/);
});

test("a baseline at the size limit stays unknown if its negative control exceeds the limit", () => {
  const state = {
    published: true,
    units: 7,
    ...Object.fromEntries(Array.from({ length: 63 }, (_, i) => [`pad${i}`, "x".repeat(1024)])),
    tail: "",
  };
  state.tail = "x".repeat(MAX_BYTES - encode(state).length);
  const bounded = encode(state);
  assert.equal(bounded.length, MAX_BYTES);
  const { proof } = proofFor(bounded);
  assert.equal(proof.report.verdict, "unknown");
  assert.equal(proof.report.reason, "control-survived");
  assert.equal(proof.report.checks[0].controlRejected, null);
});

test("failed and unknown evidence cannot produce a certificate", () => {
  for (const state of [encode({ published: false, units: 7 }), Buffer.from("invalid")]) {
    const { bytes, certifier, proof } = proofFor(state);
    assert.throws(() => certify(bytes, state, encode(proof.envelope), certifier.privateKey), /Only proven/);
  }
});

test("artifact, run and policy changes invalidate otherwise genuine evidence", () => {
  const { state } = scenario();
  const { bytes, policy, certifier, proof } = proofFor(state);
  const evidence = encode(proof.envelope);
  const receipt = encode(certify(bytes, state, evidence, certifier.privateKey));
  assert.equal(evaluate(loadPolicy(bytes), Buffer.concat([state, Buffer.from("\n")])).verdict, "unknown");
  for (const changed of [
    encode({ ...policy, run: "e".repeat(64) }),
    encode({ ...policy, checks: [policy.checks[0]] }),
    Buffer.concat([bytes, Buffer.from("\n")]),
  ]) {
    assert.throws(() => certify(changed, state, evidence, certifier.privateKey), /independent replay/);
    assert.throws(() => inspectCertificate(changed, receipt), /does not match/);
  }
});

test("wrong roles, same key, private keys in policy and ambiguous checks fail closed", () => {
  const { state } = scenario();
  const { bytes, policy, verifier, certifier, proof } = proofFor(state);
  assert.throws(() => attest(bytes, state, certifier.privateKey), /does not match role/);
  assert.throws(() => certify(bytes, state, encode(proof.envelope), verifier.privateKey), /does not match role/);
  assert.throws(() => attest(encode({ ...policy, certifierKey: verifier.publicKey }), state, verifier.privateKey), /different keys/);
  assert.throws(() => attest(encode({ ...policy, verifierKey: verifier.privateKey }), state, verifier.privateKey), /public SPKI/);
  const trailing = encode({ ...policy, verifierKey: verifier.publicKey + "synthetic extra text" });
  assert.throws(() => loadPolicy(trailing), /canonical public SPKI/);
  for (const changes of [
    { run: policy.run + "\n" },
    { checks: [] },
    { checks: [policy.checks[0], policy.checks[0]] },
    { checks: [{ field: "published", equals: true, control: true }] },
  ]) {
    assert.throws(() => loadPolicy(encode({ ...policy, ...changes })), /Invalid/);
  }
});

test("edited payloads, wrong envelope types and outsider signatures are rejected", () => {
  const { state } = scenario();
  const { bytes, certifier, proof } = proofFor(state);
  const altered = { ...proof.envelope, payload: encode({ ...proof.report, reason: "other" }).toString("base64") };
  assert.throws(() => certify(bytes, state, encode(altered), certifier.privateKey), /Signature verification/);
  assert.throws(() => inspectCertificate(bytes, encode(proof.envelope)), /Invalid evidence envelope/);
  const outsider = generateKeyPairSync("ed25519");
  const invalid = { ...proof.envelope, signatures: [{ sig: sign(null, Buffer.from("proof"), outsider.privateKey).toString("base64") }] };
  assert.throws(() => certify(bytes, state, encode(invalid), certifier.privateKey), /Signature verification/);
});

test("certifier rejects a verifier-signed report inconsistent with independent replay", () => {
  const good = encode({ published: true, units: 7 });
  const bad = encode({ published: false, units: 7 });
  const { bytes, verifier, certifier, proof } = proofFor(bad);
  const forged = { ...proof.report, verdict: "proven", checks: proofFor(good).proof.report.checks };
  const body = encode(forged);
  const { payloadType } = proof.envelope;
  // Construct the DSSE preimage independently of the implementation under test.
  const preimage = Buffer.concat([Buffer.from(["DSSEv1", payloadType.length, payloadType, body.length, ""].join(" ")), body]);
  const envelope = {
    payloadType, payload: body.toString("base64"),
    signatures: [{ sig: sign(null, preimage, verifier.privateKey).toString("base64") }],
  };
  assert.throws(() => certify(bytes, bad, encode(envelope), certifier.privateKey), /independent replay/);
});
