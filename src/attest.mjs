import { createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { decode, encode, hasKeys, isDigest, sha256 } from "./format.mjs";
import { evaluate, loadPolicy } from "./evaluate.mjs";

const EVIDENCE = "application/vnd.reviewbud.evidence.v1+json";
const CERTIFICATE = "application/vnd.reviewbud.certificate.v1+json";

function pae(type, bytes) {
  return Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(type)} ${type} ${bytes.length} `), bytes]);
}

function fingerprint(key) {
  if (key.asymmetricKeyType !== "ed25519") throw new Error("Expected Ed25519 key");
  return sha256(key.export({ type: "spki", format: "der" }));
}

function publicKey(pem) {
  if (!pem.startsWith("-----BEGIN PUBLIC KEY-----\n")) throw new Error("Policy requires public SPKI keys");
  return createPublicKey(pem);
}

function trust(policyBytes) {
  const policy = loadPolicy(policyBytes);
  const verifier = publicKey(policy.verifierKey);
  const certifier = publicKey(policy.certifierKey);
  if (fingerprint(verifier) === fingerprint(certifier)) throw new Error("Signer roles must use different keys");
  return { policy, verifier, certifier };
}

function seal(type, body, privatePem, expectedPublicKey) {
  const key = createPrivateKey(privatePem);
  if (fingerprint(createPublicKey(key)) !== fingerprint(expectedPublicKey)) throw new Error("Signing key does not match role");
  const payload = encode(body);
  return {
    payloadType: type,
    payload: payload.toString("base64"),
    signatures: [{ sig: sign(null, pae(type, payload), key).toString("base64") }],
  };
}

function base64(value) {
  if (typeof value !== "string") throw new Error("Invalid base64");
  const bytes = Buffer.from(value, "base64");
  if (value !== bytes.toString("base64")) throw new Error("Invalid base64");
  return bytes;
}

function open(bytes, type, key) {
  const envelope = decode(bytes);
  if (!hasKeys(envelope, ["payloadType", "payload", "signatures"]) || envelope.payloadType !== type
    || !Array.isArray(envelope.signatures) || envelope.signatures.length !== 1
    || !hasKeys(envelope.signatures[0], ["sig"])) {
    throw new Error("Invalid evidence envelope");
  }
  const payload = base64(envelope.payload);
  const signature = base64(envelope.signatures[0].sig);
  if (signature.length !== 64 || !verify(null, pae(type, payload), key, signature)) throw new Error("Signature verification failed");
  return payload;
}

export function attest(policyBytes, stateBytes, verifierPem) {
  const { policy, verifier } = trust(policyBytes);
  const report = evaluate(policy, stateBytes);
  return { report, envelope: seal(EVIDENCE, report, verifierPem, verifier) };
}

export function certify(policyBytes, stateBytes, evidenceBytes, certifierPem) {
  const { policy, verifier, certifier } = trust(policyBytes);
  const signedReport = open(evidenceBytes, EVIDENCE, verifier);
  const report = evaluate(policy, stateBytes);
  if (!signedReport.equals(encode(report))) throw new Error("Evidence differs from independent replay");
  if (report.verdict !== "proven") throw new Error("Only proven evidence can be certified");
  return seal(CERTIFICATE, {
    version: 1, run: policy.run, policy: policy.digest, subject: policy.subject,
    evidence: sha256(evidenceBytes), verdict: "proven",
  }, certifierPem, certifier);
}

export function inspectCertificate(policyBytes, certificateBytes) {
  const { policy, certifier } = trust(policyBytes);
  const receipt = decode(open(certificateBytes, CERTIFICATE, certifier));
  if (!hasKeys(receipt, ["version", "run", "policy", "subject", "evidence", "verdict"])
    || receipt.version !== 1 || receipt.run !== policy.run || receipt.policy !== policy.digest
    || receipt.subject !== policy.subject || receipt.verdict !== "proven"
    || !isDigest(receipt.evidence)) {
    throw new Error("Certificate does not match the expected run, subject and policy");
  }
  return receipt;
}

// Validate trust configuration before advertising MCP tools.
export function validateTrust(policyBytes) {
  trust(policyBytes);
}
