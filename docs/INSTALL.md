# Installation and first verification

Clone the repository and run the CLI with Node.js 22 or later on macOS or Linux. No package installation, credentials, model calls or background service are required.

```sh
node src/cli.mjs --help
npm test
```

## Exercise all three roles

This walkthrough uses an ephemeral directory outside the checkout and generates two keys locally. Keep verifier and certifier keys in separate trust domains for real workloads.

```sh
umask 077
DEMO_DIR="$(mktemp -d)"
node examples/demo-files.mjs "$DEMO_DIR"

node src/cli.mjs evaluate "$DEMO_DIR/policy.json" < "$DEMO_DIR/state.json"
node src/cli.mjs attest "$DEMO_DIR/policy.json" "$DEMO_DIR/state.json" \
  "$DEMO_DIR/verifier.pem" > "$DEMO_DIR/evidence.json"
node src/cli.mjs certify "$DEMO_DIR/policy.json" "$DEMO_DIR/state.json" \
  "$DEMO_DIR/evidence.json" "$DEMO_DIR/certifier.pem" > "$DEMO_DIR/certificate.json"
node src/cli.mjs inspect "$DEMO_DIR/policy.json" "$DEMO_DIR/certificate.json"
```

For the negative example, pass a bare flag to the same evaluation.

```sh
printf '{"passing":true}' | node src/cli.mjs evaluate "$DEMO_DIR/policy.json"
```

It reports `unknown` for a different subject. When the operator pins that subject for a fresh evaluation, the absent expected fields produce `failed`. Both verdicts prevent certification. `evaluate` and `attest` exit with 0 for proven, 1 for failed, and 2 for unknown or an input error. `attest` signs completed reports for all three verdicts. `certify` and `inspect` exit with 0 on success and 2 on refusal.

For a real evaluation, the operator predefines the assertions from the task contract, obtains the state from an authoritative source and allocates a fresh random 32-byte run identifier. Serialize the state as compact JSON with `JSON.stringify` and an optional final LF. Set the trusted policy's subject to the SHA-256 of the exact bytes that are evaluated. Policy byte changes, including a trailing newline, create a new scope.

## Isolated evaluation

Use a verifier outside the producer workspace. The Linux example assumes an already available and approved Node image reference pinned by digest in `NODE_IMAGE`. Give the container only the evaluator sources and the operator policy with public keys, with the candidate state on stdin.

```sh
docker run --rm --pull=never -i --network=none --read-only \
  --user 65532:65532 --cap-drop=ALL --security-opt=no-new-privileges \
  --memory=128m --cpus=1 --pids-limit=32 \
  --mount "type=bind,src=$PWD/src,dst=/app,readonly" \
  --mount "type=bind,src=$POLICY_FILE,dst=/policy.json,readonly" \
  --entrypoint node "$NODE_IMAGE" --permission \
  --allow-fs-read=/app --allow-fs-read=/policy.json \
  /app/cli.mjs evaluate /policy.json < "$STATE_FILE"
```

Use absolute input paths, allow the container UID to read the policy through controlled ownership or ACLs, and set a bounded job timeout in the caller. Start from a trusted checkout and give sensitive policies private storage. The Docker recipe is documented for Linux. The measured sandbox test uses macOS Seatbelt and Node permissions with a synthetic file and a local socket. Treat each execution boundary as requiring qualification on its target runner. Keep role keys outside this container and outside the agent workspace.
