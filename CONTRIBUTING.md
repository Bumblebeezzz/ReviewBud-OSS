# Contributing

Open an issue for a new verifier capability and include a synthetic scenario with an observable postcondition and a clear negative control. For vulnerability reports, follow the [security policy](SECURITY.md).

Use a focused branch and describe the trust boundary, expected verdicts and reproduction commands in the pull request. Run `npm test`, `npm run demo`, `npm run bench`, and `node bench/mutation.mjs`. Add a regression for changes to signing, parsing or gate behavior. Test both a valid input and a nearby refusal.

The project aims for deterministic output, explicit limits, a small dependency surface and test data that can be published. Document dependency rights and provenance before adding dependencies, copied code or external fixtures.
