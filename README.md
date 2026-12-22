# VaultNest

Self-hosted end-to-end encrypted secrets sync in Rust. The server stores only encrypted blobs and user metadata; the master password and encryption keys never leave the client.

## How it works

- Server authentication uses `username` and a separate `auth_password` (Argon2id hash); sessions are random bearer tokens stored as SHA-256 hashes.
- The client derives a 32-byte key from `master_password` and a random salt with Argon2id, then encrypts the vault JSON with XChaCha20-Poly1305.
- Optimistic versioning: `PUT /api/vault` sends `base_version`; stale writes receive `409 Conflict`.

## CLI

```bash
# Server
vaultnest serve --listen 127.0.0.1:8080 --db data/vaultnest.db

# Register and log in
export VAULTNEST_AUTH_PASSWORD="server-login-password"
vaultnest --server http://127.0.0.1:8080 register --username alice
TOKEN=$(vaultnest --server http://127.0.0.1:8080 login --username alice)

# Client operations
export VAULTNEST_TOKEN="$TOKEN"
export VAULTNEST_MASTER_PASSWORD="my-master-password"
vaultnest add github --secret ghp_xxx
vaultnest list
vaultnest get github
vaultnest remove github
```

Use `--secret-env ENV_NAME` to pass a secret through an environment variable.

## HTTP API

| Method | Path | Description |
| --- | --- | --- |
| GET | `/health` | Health check |
| POST | `/api/register` | Register user |
| POST | `/api/login` | Get bearer token |
| GET | `/api/vault` | Fetch encrypted vault |
| PUT | `/api/vault` | Save vault with `base_version` |

## Limitations

- Custom protocol; not Bitwarden-compatible.
- One vault per user; no organizations, attachments, TOTP, WebAuthn or recovery.
- Not security-audited; use TLS and backups in production.

## License

AGPL-3.0-only. See `LICENSE`.
