# Hemefox security policy

## Report a problem privately

Use **Security → Advisories → Report a vulnerability** on the GitHub repository. Keep details out of public issues and pull requests. Include the affected version or commit, operating system, mode (embedded, single node, core or gateway), observed impact and a minimal way to reproduce the problem with synthetic data. Remove signing keys, tokens, personal data and live connection details.

The supported release series is `0.1.x`. Releases before `0.1.0` are outside that support window. The response targets are acknowledgement within 48 hours and initial triage within five business days. The maintainers coordinate publication with the reporter after a fix is available. Indicate whether you want credit.

## Trust boundaries

| Boundary | What to configure |
| --- | --- |
| Client and server | Terminate HTTPS and WSS at a trusted proxy. Preserve the host and WebSocket upgrade headers. Restrict browser origins. Development mode grants anonymous access and local administration. Keep it on loopback. |
| Identity provider | Configure issuer, audience and verification keys. Protect the signing authority and administrative claims. Use asymmetric verification on gateways. Cores independently check forwarded identities. |
| Documents and subscriptions | Write explicit read, list and mutation rules. Row policies run before query limits. A change of WebSocket identity retires the caller's watches. Establish new watches under the new identity. |
| Gateway and Raft links | Keep the listeners private. Use separate gateway and Raft secrets. Mount only the gateway key on a gateway host. Rotate one role at a time, leaving both keys available to receivers during the transition. |
| Storage and archives | Restrict access to the data directory. Keep backups in a separate failure domain. Preserve the archive signing key independently and verify restores on an isolated host. |
| Operators and Studio | Restrict access to administration routes and metrics. Enable `--metrics-require-auth` and provide a verified metrics or administrator token to the collector. Protect the workstation used to administer data. |

The [authentication guide](docs/AUTH_PROVIDERS.md) includes a working two-user policy example. See [subscription recovery](docs/REALTIME.md), [deployment and key rotation](docs/DEPLOY_TOPOLOGIES.md) and [storage recovery](docs/STORAGE.md) for operational procedures.
