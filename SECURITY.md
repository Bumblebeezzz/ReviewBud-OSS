# Security policy

Report suspected vulnerabilities through GitHub private vulnerability reporting when enabled, or contact a maintainer through a private channel. Include the affected revision, impact and minimal synthetic reproduction. Keep keys, traces, sensitive values and active incident details out of public issues.

For any trusted deployment, run reviewed code outside the producer workspace and keep policy, snapshot acquisition, evidence storage and signer credentials under operator control. Restrict input paths to regular files staged in operator-owned directories. The CLI rejects terminal symlink inputs. Protect the parent directories, since the CLI intentionally accepts operator-specified paths.

MCP requests can only inspect a supplied certificate against a fixed startup policy. Its server is stdio-only and bounds inputs. A certificate authenticates an evaluation and its exact scope. A producer-controlled snapshot or a compromised collector can still misrepresent world state. Use read-only acquisition from the actual system and retain independent provenance. An evaluator and certifier that share a compromised runtime or key store can both misbehave.

A hash of low-entropy data can reveal its value by enumeration. Keep reports private if field names or digests are sensitive. Rotate compromised trust policies and keys, and invalidate affected runs at the consuming system. Archive the signed evidence needed for incident review, and rerun with a fresh scope after restoring trust.
