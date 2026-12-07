import { generateKeyPairSync, randomBytes } from "node:crypto";
import { encode, sha256 } from "../src/format.mjs";

export function scenario(state = encode({ published: true, units: 7 })) {
  const keys = () => generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const verifier = keys();
  const certifier = keys();
  const policy = {
    version: 1,
    run: randomBytes(32).toString("hex"),
    subject: sha256(state),
    verifierKey: verifier.publicKey,
    certifierKey: certifier.publicKey,
    checks: [
      { field: "published", equals: true, control: false },
      { field: "units", equals: 7, control: 8 },
    ],
  };
  return { state, policy, verifier, certifier };
}
