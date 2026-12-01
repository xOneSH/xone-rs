# Security policy

## Reporting

Do not file a public issue, discussion or pull request for a vulnerability.

Report it privately through the GitHub form (Security tab, "Report a vulnerability": https://github.com/xOneSH/xone-rs/security/advisories/new) or by email to hello@xone.sh with `xOneRS security` in the subject. Include the version (`xone --version`), the affected component, the steps to reproduce, and the impact you expect. Encrypt it if you can; ask for a key in a first short message.

## Scope

In scope: the `xone` node and its crates in this repository (consensus, execution, state, sync, P2P, RPC and Engine API, the signer and remote-signer envelope), the release artifacts, and the scripts under `ops/` and `ci/` that build or install them.

Out of scope: nodes, RPC endpoints and test networks run by others; other XDC clients; findings that need a host that is already compromised; denial of service by traffic volume alone.

## Supported versions

| Version | Security fixes |
|---|---|
| Latest `0.2.x` release | Yes |
| The release before it | Yes, for 30 days after the latest release |
| Older | No: upgrade |

## Response

- Acknowledgement in 3 working days.
- Triage and severity in 10 working days.
- Coordinated disclosure: a fix and a public advisory within 90 days of the report, earlier when a fix ships, later only by agreement with the reporter. A fixed report ends as a signed client advisory (`docs/ops/advisories.md`).
- Reporters are credited in the advisory unless they ask not to be.
