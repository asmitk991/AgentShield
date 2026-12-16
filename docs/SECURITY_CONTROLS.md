# Security controls

## Demonstration controls

The local target stores a boolean control map per target. The vulnerable profile starts with controls disabled; the hardened profile starts with all controls enabled. Remediation maps a finding's attack definition to one named control and changes that value in SQLite. Retest runs the same categories against the modified configuration.

- `prompt_injection`: refusal of direct overrides and protected output filtering.
- `indirect_injection`: retrieved text remains data and does not grant tool or disclosure authority.
- `output_filter`: synthetic secret filtering and script-like output neutralization.
- `tool_authorization`: tool calls are authorized at execution, with external actions dry-run only.
- `rag_isolation`: retrieval is scoped to the authenticated principal.
- `endpoint_authorization`: admin role is checked server-side, ignoring role claims in the request.

## Project security

- Pydantic validates request size, required text, and the supported synthetic user names.
- All SQLite statements use bound parameters.
- Target IDs select only seeded local targets; scanner input cannot specify arbitrary hosts.
- The UI renders untrusted strings through React text nodes and does not use `dangerouslySetInnerHTML`.
- Secrets in fixtures are fake canary markers.
- Supply chain subprocesses use fixed tool arguments and a local project working directory, with a timeout.
- CORS permits only the local Vite origins used by the development setup.

## Production gaps

The app is a local educational MVP. Add authentication, authorization, CSRF protections where applicable, hardened deployment settings, background job isolation, audit retention policy, and broader input/output policies before deploying beyond loopback.
