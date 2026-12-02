# Contributing

Keep changes small, local-first and explicit about security boundaries.

## Before opening a change

- Run `npm ci` and `npm test`.
- Run `npm audit --omit=dev --audit-level=high` when dependencies or packaging change.
- Keep reports, captures, experiments and local browser state under ignored `__development/`.
- Do not commit credentials, local paths, generated build trees or raw private evidence.

## Security-sensitive changes

Add regression coverage for URL policy, redirect handling, proxy behavior, dashboard authorization,
report escaping and package boundaries when applicable. `--allow-private` is for intentional local
testing only; it is not an operating-system network boundary.

## Releases

Do not create tags, publish packages or upload GitHub Release artifacts without maintainer approval.
The private CLI package must pass its clean-install smoke test and production dependency audit.
