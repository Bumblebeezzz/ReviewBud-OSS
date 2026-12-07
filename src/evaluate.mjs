import { createPublicKey } from "node:crypto";
import { decode, encode, hasKeys, isDigest, MAX_BYTES, sha256 } from "./format.mjs";

const FIELD = /^[a-zA-Z][a-zA-Z0-9_-]{0,63}(?![\s\S])/;

function scalar(value) {
  return value === null || typeof value === "boolean" || Number.isSafeInteger(value)
    || (typeof value === "string" && value.length <= 1024);
}

export function fingerprint(key) {
  if (key.asymmetricKeyType !== "ed25519") throw new Error("Expected Ed25519 key");
  return sha256(key.export({ type: "spki", format: "der" }));
}

function publicKey(pem) {
  if (!pem.startsWith("-----BEGIN PUBLIC KEY-----\n")) throw new Error("Policy requires public SPKI keys");
  const key = createPublicKey(pem);
  if (key.export({ type: "spki", format: "pem" }) !== pem) throw new Error("Policy key must contain one canonical public SPKI block");
  return key;
}

export function loadPolicy(bytes) {
  const policy = decode(bytes);
  if (!hasKeys(policy, ["version", "run", "subject", "verifierKey", "certifierKey", "checks"])
    || policy.version !== 1 || !isDigest(policy.run)
    || !isDigest(policy.subject)
    || ![policy.verifierKey, policy.certifierKey].every(key => typeof key === "string" && key.length <= 512)
    || !Array.isArray(policy.checks) || policy.checks.length < 1 || policy.checks.length > 64) {
    throw new Error("Invalid policy");
  }
  const fields = new Set();
  for (const check of policy.checks) {
    if (!hasKeys(check, ["field", "equals", "control"]) || typeof check.field !== "string"
      || !FIELD.test(check.field) || fields.has(check.field)
      || !scalar(check.equals) || !scalar(check.control) || check.equals === check.control) {
      throw new Error("Invalid or duplicate check");
    }
    fields.add(check.field);
  }
  const verifier = publicKey(policy.verifierKey);
  const certifier = publicKey(policy.certifierKey);
  if (fingerprint(verifier) === fingerprint(certifier)) throw new Error("Signer roles must use different keys");
  return { ...policy, digest: sha256(bytes), verifier, certifier };
}

function stateFrom(bytes) {
  const state = decode(bytes);
  if (!state || typeof state !== "object" || Array.isArray(state)
    || Object.keys(state).length > 128
    || !Object.entries(state).every(([field, value]) => FIELD.test(field) && scalar(value))) {
    throw new Error("Expected a flat state object");
  }
  return state;
}

function matches(state, { field, equals }) {
  return Object.hasOwn(state, field) && state[field] === equals;
}

export function evaluate(policy, bytes) {
  const report = {
    version: 1,
    run: policy.run,
    policy: policy.digest,
    subject: bytes.length <= MAX_BYTES ? sha256(bytes) : null,
    verdict: "unknown",
    reason: "subject-mismatch",
    checks: [],
  };
  if (report.subject !== policy.subject) return report;
  let state;
  try {
    state = stateFrom(bytes);
  } catch {
    return { ...report, reason: "invalid-state" };
  }
  const checks = policy.checks.map(check => {
    const baseline = matches(state, check);
    if (!baseline) return { field: check.field, baseline, controlRejected: null, controlDigest: null };

    const controlBytes = encode({ ...state, [check.field]: check.control });
    if (controlBytes.length > MAX_BYTES) return { field: check.field, baseline, controlRejected: null, controlDigest: null };
    const controlRejected = !matches(stateFrom(controlBytes), check);
    return { field: check.field, baseline, controlRejected, controlDigest: sha256(controlBytes) };
  });
  if (checks.some(check => !check.baseline)) return { ...report, checks, verdict: "failed", reason: "postcondition" };
  if (checks.some(check => !check.controlRejected)) return { ...report, checks, reason: "control-survived" };
  return { ...report, checks, verdict: "proven", reason: "bounded-state-match" };
}
