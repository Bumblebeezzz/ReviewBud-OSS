# Roadmap

1. Qualify the private release candidate with independent exact-revision review, rights clearance and a second independently maintained evidence consumer.
2. Add reference observation adapters for a local database transaction and an isolated CI job. Evaluate each adapter against a genuine, separately acquired final state.
3. Run an externally maintained holdout corpus and report false acceptance, false refusal, unknown rates and runtime. Include state acquisition errors and replay across different trust domains.
4. Evaluate an OCI-based verifier deployment on Linux and try Inspect and in-toto integration against their documented interfaces.
5. Collect feedback from maintainers and researchers after release approval. Prioritize independently reported failure modes and tests that reproduce them.
