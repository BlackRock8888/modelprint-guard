# AINQUEST ModelPrint Guard — verify AI model claims before you trust an API

**What model am I talking to?** If your app uses an AI gateway, the name printed in the answer is not enough. AINQUEST ModelPrint Guard is an open-source, offline Python tool and agent skill for checking the intended endpoint, model label, possible credential exposure and reported token usage.

It gives you a local allow/block decision and sanitized evidence labels. It does **not** authenticate actual remote model execution. No network calls, telemetry, third-party dependencies or automatic transmission. Requires Python 3.9+. This is an early v0.1.0 prototype, not a certified security control.

[FAQ: how to check the model you are using](FAQ.md) · [Verification design](references/verification.md) · [Contribute](CONTRIBUTING.md)

## Quick start (synthetic data only)

From this folder:

```sh
python3 scripts/preflight.py --policy examples/policy.json < examples/request.json
python3 -m unittest discover -s tests -v
```

Status codes: 0 = local preflight passed (not an authorization to transmit); 2 = blocked or evidence mismatch; 3 = malformed policy/request. JSON output contains no raw prompts, endpoint, credentials, model names or values.

## Open synthetic benchmark

Start with [MP-001: six passengers and four bags](benchmarks/MP-001-synthetic-route.md). It includes the exact prompt, expected JSON and a seven-point scoring rubric. Run the same task across models; compare correctness, latency and token accounting. A correct answer does not authenticate a model.

## Envelope and trust configuration

The policy file is a **local, independently maintained** configuration with exact HTTPS endpoint strings and explicit accepted model IDs. The example uses a reserved example domain and fictional model; no service is called. Replace it with your approved, verified route and exact model. No wildcard, credentials, query, fragment, encoded path, IP host, or custom port. A host suffix, lookalike domain or alternate route is not automatically acceptable. This script does not resolve DNS, validate TLS certificates or follow URLs.

Input is one JSON object from standard input:

| Key | Purpose |
|---|---|
| endpoint | Exact intended request endpoint; must match policy |
| expected_model | The model you intend to use |
| payload | Request object, containing model equal to expected_model |
| observed (optional) | Object with returned_model, local_input_tokens, reported_input_tokens, optional reported_output_tokens and cached_input_tokens; values only from local accounting/received usage |
| require_attestation (optional) | Boolean; true fails closed in this prototype (no implemented crypto verifier) |

Do not include credentials or separate headers in the envelope. Standard scanner detects select provider key formats, authorization values, private-key markers and assigned secret fields. `--strict` adds a conservative entropy check of sufficiently long token-like values, with possible false positives. It detects patterns, not all secrets/PII or embedded/encoded material, and is not a DLP replacement. Scan only inside trusted local environments; no document extraction is implemented. If a secret is detected, remove it from payload before proceeding; do not automatically send a redacted version.

For usage comparisons, use the same tokenizer and serialization convention, state what tool wrappers/system context/cache are counted, and treat overhead as inconclusive. Returned identifiers and usage can be self-reported by the gateway. This tool only reports evidence. Attestation is deliberately unsupported and fail-closed when required. See the [verification design](references/verification.md) for integration next steps.

## Integration and contribution

Wrap the actual HTTP client and scan the final serialized request before any network or application logging. Allowlist independently verified routes, enforce no redirects and actual TLS/egress controls. Re-check if a destination, request or model changes; keep credentials separately in a local vault and avoid cross-tenant storage.

Proposed next iteration: provider-specific verified signed receipt adapters, independent review, synthetic corpus expansion and integration tests; no customer data or keys in issues, PRs or fixtures. The project is offered under the [MIT License](LICENSE). Review and test your integration before production use.
