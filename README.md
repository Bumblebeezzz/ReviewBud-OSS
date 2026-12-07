# ReviewBud OSS

ReviewBud OSS checks whether a bounded observation supports an agent's claimed outcome. An evaluator reads the observed state, tests explicit postconditions and changes one field at a time to check that the same assertion rejects a negative control. A separate certifier verifies the evaluator's signature and replays the checks before issuing an acceptance certificate.

Use it for local agent evaluations and regression gates when the outcome can be represented as a small, independently collected JSON object. A certificate covers the configured state and run. Its strength depends on how the operator acquired that observation and selected the postconditions.

## Try it

Use Node.js 22 or newer on macOS or Linux. The project has zero npm dependencies.

```sh
npm test
npm run demo
npm run bench
node bench/mutation.mjs
```

The demo verifies two synthetic state assertions and rejects a producer's bare success flag. The included [benchmark](docs/BENCHMARKS.md) records that comparison and the results of five implementation mutations.

## Integrate

- [Installation and CLI walkthrough](docs/INSTALL.md)
- [Claude Code, Codex and MCP integration](docs/MCP.md)
- [Architecture, evidence format and trust model](docs/ARCHITECTURE.md)
- [Security policy](SECURITY.md)
- [Contribution guide](CONTRIBUTING.md)
- [Roadmap](docs/ROADMAP.md)

## License

The release candidate includes the proposed [Apache License 2.0 text](LICENSE-APACHE-2.0.txt). The public license grant is pending rights confirmation.
