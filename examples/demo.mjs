import { scenario } from "./scenario.mjs";
import { attest, certify, inspectCertificate } from "../src/attest.mjs";
import { encode } from "../src/format.mjs";

const { state, policy, verifier, certifier } = scenario();
const trustedPolicy = encode(policy);
const proof = attest(trustedPolicy, state, verifier.privateKey);
const certificate = certify(trustedPolicy, state, encode(proof.envelope), certifier.privateKey);
const forgedClaim = attest(trustedPolicy, encode({ passing: true }), verifier.privateKey);
console.log(JSON.stringify({
  checks: proof.report.checks,
  receipt: inspectCertificate(trustedPolicy, encode(certificate)),
  submittedFlagVerdict: forgedClaim.report.verdict,
}, null, 2));
