# Security policy

WebTimize Inspector is a local CLI and dashboard. Report vulnerabilities in the current source or
release artifacts privately through the repository's GitHub Security tab when private reporting is
available. Do not put credentials, private scan targets or an exploit for a live service in a public
issue. If private reporting is unavailable, contact the repository maintainer through GitHub before
publishing details.

## Supported versions

Only the latest tagged release receives security fixes. The tool runs locally and does not transmit
scanned data by itself.

## Reporting details

Use GitHub Security Advisories (Security tab → Advisories → Report a vulnerability) when available.
Include the Inspector version or commit, command and flags, whether the target was a local fixture
or remote URL, and reproduction steps without credentials, tokens or private session data.

## Scope

In scope: URL and redirect policy, SSRF defenses, validating-proxy boundaries, dashboard
authorization, report escaping, local-server behavior, browser isolation and package integrity.

Out of scope: vulnerabilities in scanned sites, browser or operating-system bugs, denial-of-service
testing against shared infrastructure, and issues requiring an already-compromised local account.

Please include the affected version or commit, a minimal reproduction, impact and any safe
mitigation. No response-time or bounty commitment is made.

## Scope notes

The dashboard binds to loopback and requires its per-run token; do not expose it beyond the machine.
`inspector verify --allow-private` is an explicit opt-in for non-public targets; use it only where
you are authorized to scan.
