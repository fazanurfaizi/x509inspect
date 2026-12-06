# PKI Lab (stub)

The previous Compose stack (step-ca, Vault, Keycloak, Postgres) and its
walkthrough were removed on purpose. This directory is now a scaffold.

- Build guide: [`docs/deploy.md`](../../docs/deploy.md)
- `docker-compose.yml` is comments-only. It defines no services until you build
  the stack yourself.

Lab rules:

- Treat everything here as disposable and local-only.
- Never expose lab ports beyond `127.0.0.1`.
- Never reuse lab credentials, keys, or certificates outside the lab.
- Never describe this stack as production PKI.

For the exact service list, ports, health checks, and bootstrap steps to
recreate, follow the implementation guide in order.
