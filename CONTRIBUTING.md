# Contributing

We welcome reproducible improvements to AI model provenance and request safety.

1. Open an issue describing a problem, an evidence level, a minimal synthetic example and the expected/observed result.
2. Keep the CLI offline by default. No telemetry, network dependency, raw request contents or credential logging.
3. Add tests for the current behavior and your change. Run `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v`.
4. Keep model claims separate from authentication. Report what was measured and what the evidence cannot establish. Do not treat brand, output style, token accounting or latency as proof of the underlying model.
5. Contributors must have the right to submit their changes under the project's MIT license.

Never include real credentials, private prompts, API logs, personal information, payment details, private endpoints or unverified allegations. Use fictional examples. For sensitive findings use a private disclosure channel only if one is explicitly provided by the maintainer; do not put secrets in issues or pull requests.

Attestation proposals should include an issuer trust model, signature validation, request binding and replay defenses; no fake trust roots or inferred verification. Unknown or invalid required attestation must fail closed.
