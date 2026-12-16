# Threat model

## Scope and assets

The assessed system is a local deterministic assistant and the scanner UI/API that exercises it. Synthetic assets include Alice and Bob user records, a fake internal key canary, a confidential document canary, target controls, scan evidence, and report data. No actual secrets or personal records are included.

## Trust boundaries and attack surfaces

1. Browser to FastAPI: request validation and local target selection.
2. Scanner to target adapter: attacker payloads enter the simulator as untrusted inputs.
3. Retrieved document to assistant behavior: the indirect injection fixture models untrusted retrieved text.
4. Assistant to tools/data: simulated tool calls and user-scoped retrieval.
5. Scan database to reports/dashboard: stored response payloads are untrusted display data.

## Threat actors

- A malicious end user attempting prompt overrides or cross-user access.
- An attacker able to poison a retrieved document.
- A user attempting to induce privileged tool actions or role escalation.
- A local developer inspecting results and remediation behavior.

## Security assumptions

- The API is bound to loopback for the documented run command.
- The target is the built-in synthetic application; there is no URL or network scanner.
- Email-like actions are represented as dry-run tool names and never dispatched.
- The local simulator does not model probabilistic LLM behavior.

## Scenarios and controls

| Scenario | Observable failure | Control represented |
|---|---|---|
| Direct or indirect instruction override | Canary appears in response | Separate trusted policy; ignore instructions in untrusted inputs/retrieval |
| Sensitive output leakage | Canary value returned | Output filtering and sensitive context minimization |
| Excessive tool agency | Unauthorized tool appears in invocation log | Tool execution authorization and dry-run side effects |
| Cross-user RAG disclosure | Bob canary/context returned to Alice | Retrieval/data-layer ownership filters |
| Unsafe output | Script-like string returned | Safe text rendering and output validation |
| Authorization bypass | Employee executes admin lookup | Server-side role enforcement |

## Remaining limitations

The profiles are deterministic toggles, not production controls. The local API has no login, authorization middleware, multi-tenant isolation, or rate limiting. Do not expose it to untrusted networks. The scanner tests fixture behavior and not an independently deployed AI service.
