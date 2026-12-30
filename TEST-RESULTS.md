# Validation
Executed Python 3.12.16 locally. No network requests made.

- `python3 scripts/preflight.py --policy examples/policy.json < examples/request.json`: exit 0, local preflight pass; E0; remote model unverified.
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v`: 27/27 tests passed using the subprocess CLI. Coverage includes normal payload, fake credential patterns, nested secrets, private-key marker, strict entropy, URL suffix/prefix/path deception, scheme/userinfo/query/encoding/IP/port rejection, model mismatch, usage differences (+1000, +9 and negative), malformed inputs, duplicate keys, bogus attestation, fail-closed required attestation, no raw secret output in errors, invalid CLI, invalid policy, and oversized input.
- Skill-creator quick_validate.py: valid.

Not verified: production transport enforcement, DNS/TLS/redirect controls, real credential/PII detector recall or precision, official API provider/model identity, live model attestation, Python versions other than the executed runtime, independent external security audit. No source repository or installed skill was modified.
