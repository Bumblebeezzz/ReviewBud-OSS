# Benchmark results

Reproduce from the checkout:

```sh
npm test
npm run bench
node bench/mutation.mjs
```

## Synthetic outcome verification

The 16-case corpus in `bench/benchmark.mjs` contains four valid observations and 12 invalid or uncertain observations. A deliberately naive baseline accepts a submitted JSON `passing: true` flag. It models the self-report anti-pattern and is separate from any current production implementation.

| Metric | Submitted flag | ReviewBud OSS |
| --- | ---: | ---: |
| Correct positive decisions | 2 / 4 | 4 / 4 |
| False acceptances | 11 / 12 | 0 / 12 |
| Exact three-way verdicts | 3 / 16 | 16 / 16 |

Measured on macOS x64 with Node.js v24.14.1 on 2026-12-07 (Sydney). The warm in-process evaluation loop executed 16,000 evaluations in 163.26 ms, with a mean of 10.20 μs per evaluation. Loading policy, acquiring state, process startup, signing, MCP and sandbox overhead are outside this timing. The corpus is synthetic and developed alongside the verifier. It provides regression evidence. Estimating field performance needs independent cases and real observation collectors.

## Mutation and boundary checks

- Five of five source mutations were killed after a passing baseline. Each trial used a disposable source copy and required the named regression to go red. Timeouts and unrelated failures do not count.
- The local Node suite passed 13 of 13 tests, including four denied macOS sentinel operations covering an unapproved read, a write, a child process and a loopback connection.
- A separate OpenSSL verification of both DSSE signatures passed. A separate byte-level digest check matched the policy, observation and evidence.
- Claude Code 2.1.317 marked the stdio server connected and Codex CLI 0.159.2 accepted the stdio configuration, both with networking denied. The protocol regression executed the tool against valid and modified certificates.
