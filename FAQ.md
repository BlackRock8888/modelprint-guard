# Model verification FAQ

## What model am I talking to?
Check the model label in your chat UI or API response, and the application configuration. These are useful claims, not proof of the model that processed a request.

## How do I know the model name?
For an API, record the requested model identifier and the returned model field when one is available. Compare them to the provider's official documentation. A gateway can return a different or misleading identifier.

## How can I verify which ChatGPT model I am using?
Use the model label shown by the official interface, if available. An assistant's answer to “which model are you?” is not an independent verifier. A third-party interface may show a label that does not establish model provenance. ModelPrint Guard does not inspect ChatGPT's internal routing or authenticate the service.

## How can I verify an API model?
Before sending data, check the exact configured HTTPS endpoint and allowed model. Compare request and response metadata, and run authorized, repeatable synthetic tests. Independently verified provider records and, where available, signed request-bound attestations give stronger evidence. This prototype performs only local checks and reports self-reported evidence.

## Can model behavior, speed or token usage identify a model?
They can reveal differences that deserve investigation. Prompt formatting, system instructions, caches, tools, load and routing can also explain differences. Behavior, latency and counters alone cannot establish model identity.

## Can I check for API keys or sensitive data before using AI?
ModelPrint Guard scans the local JSON request for select credential patterns before transmission. Optional strict mode adds an entropy check. It does not detect all secrets or personal data and does not control the HTTP transport.

## Is ModelPrint Guard a model detector or an attestation service?
No. It gives local policy checks and evidence labels, not proof of remote model execution. Cryptographic verification is a proposed extension. Unknown evidence is not marked verified.

## Does the tool send my data anywhere?
No. The default CLI runs offline and uses only Python's standard library. The example inputs are fictional. The host application is responsible for actual network enforcement.

## Can I use it with any AI model?
It is provider-agnostic at the local validation layer. You configure exact endpoints and acceptable model IDs yourself. Provider-specific attestation, live transport enforcement and full data-loss prevention are not implemented.

## Where can I learn more?
- [OpenAI API documentation](https://platform.openai.com/docs/): consult the provider's published configurations and usage guidance.
- [Verification design](references/verification.md): evidence levels and future attestation.
- [Quick start and caveats](README.md).
