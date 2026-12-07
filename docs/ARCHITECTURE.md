# Architecture and trust boundaries

| Role | Inputs and authority | Output |
| --- | --- | --- |
| Producer | Task and work environment. Sends a candidate and an optional claim. | Work product and untrusted claims |
| Operator | Owns postconditions, run allocation and acquisition of authoritative state. | Trusted policy and sealed observation bytes |
| Verifier | Reads the pinned observation and policy. Holds only the verifier key. | Signed evidence containing results and control digests |
| Certifier | Receives the policy and observation separately from the signed evidence. Repeats the evaluator and holds only the certifier key. | Signed acceptance for a proven result |
| Consumer | Pins the expected policy outside the producer's control. | Scoped receipt from CLI or read-only MCP |

The implementation checks that the two Ed25519 key identities differ. Operators must give the processes separate key access and run them from reviewed code. Both replay paths share the implementation. Independent deployment and a second implementation can reduce shared failure modes.

## Evaluation

The version 1 policy contains `version`, `run`, `subject`, `verifierKey`, `certifierKey` and `checks`. The run is a 64-character lowercase hex value generated from 32 random bytes. The subject hashes the exact observation bytes. The keys are public Ed25519 SPKI PEM. Each of 1–64 unique checks specifies `field`, `equals` and a distinct `control`.

The observation is a compact, flat JSON object with up to 128 named fields. Supported values are strings up to 1,024 UTF-16 code units, safe integers, booleans and null. Field names begin with an ASCII letter and may contain up to 63 more ASCII letters, digits, underscores or hyphens. Policy, state and envelopes allow one final LF and at most 64 KiB. Round-tripping the parsed JSON back through the serializer rejects duplicate keys, ambiguous encodings and unsupported whitespace.

Each check needs a correct baseline and a rejected in-memory negative control. The control changes only its own field and uses the same assertion as the baseline. It measures sensitivity to a specified state change. The mutation benchmark additionally changes the verifier source on disposable copies and requires an observed red test.

A postcondition mismatch yields `failed`. A mismatched subject, malformed observation or inconclusive control yields `unknown`. Only a matched subject with every postcondition and control satisfied yields `proven`.

## Signed evidence

The evaluator emits a compact JSON report with the version, run, policy hash, subject hash, verdict, reason and per-field baseline and control results. It omits raw values and code output. SHA-256 digests cover exact bytes. Ed25519 signs those report bytes and their MIME type using the DSSE v1 pre-authentication encoding. The envelope uses one signature and a pinned public key. The verifier authenticates the exact payload before using it.

The certifier checks the evidence signature, re-evaluates the observation, compares the entire report byte-for-byte and issues a separate typed envelope covering the run, policy hash, subject hash and evidence hash. The consumer compares that certificate to its expected policy. Retain the evidence and observation privately if replay is required. External policy storage must allocate unique run values and enforce any one-use, expiry or revocation requirements.

The report and certificate formats are project-specific DSSE payloads. For broader software supply-chain workflows, research in-toto Statements or a Sigstore integration before adding a custom registry.

## Prior art and choices

- [Anthropic's agent evaluations](https://www.anthropic.com/research/demystifying-evals-for-ai-agents) distinguish final state from agent transcripts. [Harness design](https://www.anthropic.com/research/harness-design-long-running-apps) motivates separate generation and evaluation.
- [Petri](https://www.anthropic.com/research/petri-open-source-auditing) and [Inspect](https://inspect.aisi.org.uk/) offer richer model evaluation workflows. An external scorer integration can use ReviewBud's local exit codes.
- [Stryker](https://stryker-mutator.io/) is appropriate for broad language mutation coverage. The focused benchmark uses five explicit changes to named guards for traceability.
- [in-toto](https://github.com/in-toto/attestation) and [DSSE](https://github.com/dsse-lf/dsse/blob/master/protocol.md) specify typed, signed evidence. The implementation uses their envelope and encoding conventions with Node's cryptographic primitives.
- [Anthropic's containment patterns](https://www.anthropic.com/research/how-we-contain-claude) motivate keeping keys outside execution and testing isolation independently.


### Comparative evaluation design

Run each agent on the same resettable task environment and capture state with an independent observer before reading the agent's claims. Score against frozen assertions and use separate development and holdout tasks. Report per-task error modes, unknown rates, repeatability, and the exact agent, runtime and task revision. Change one part of the harness at a time when attributing a performance change.

- [OpenAI's audit of coding evaluations](https://openai.com/index/separating-signal-from-noise-coding-evaluations/) uses independent review to identify ambiguous or flawed benchmark tasks.
- [OpenAI's SWE-Lancer release](https://openai.com/index/swe-lancer/) illustrates independently checked end-to-end outcomes and a shareable environment.
- [Anthropic's logic-bug evaluation research](https://www.anthropic.com/research/finding-logic-bugs) motivates evaluating brittle assumptions with concrete counterexamples.
