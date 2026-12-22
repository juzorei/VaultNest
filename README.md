# VaultNest

[![CI](https://github.com/juzorei/VaultNest/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/juzorei/VaultNest/actions/workflows/ci.yml)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](https://www.rust-lang.org/)

Self-hosted end-to-end encrypted secrets sync in Rust. The server stores only encrypted blobs and user metadata; the master password and encryption keys never leave the client.

## Why VaultNest

- End-to-end encryption: server sees ciphertext, salt, nonce and version only.
- Simple self-hosting: one binary, one SQLite database.
- Separate server login password and client-side master password.
- Optimistic versioning to prevent silent overwrites.

## How it works

- Server authentication uses `username` + `auth_password` (Argon2id hash).
- Sessions are random bearer tokens; only SHA-256 token hashes are stored server-side.
- Changing the server auth password revokes every session, including the caller's.
- The client derives a 32-byte key from `master_password` and a random salt using Argon2id.
- Vault JSON is encrypted with XChaCha20-Poly1305; the server stores `salt`, `nonce`, `ciphertext` and `version`.
- `PUT /api/vault` sends `base_version`; stale writes receive `409 Conflict`.

## Quick start

```bash
git clone https://github.com/juzorei/VaultNest.git
cd VaultNest
cargo build --release

# Server
./target/release/vaultnest serve --listen 127.0.0.1:8080 --db data/vaultnest.db
```

In another terminal:

```bash
export VAULTNEST_AUTH_PASSWORD="server-login-password"
./target/release/vaultnest --server http://127.0.0.1:8080 register --username alice
TOKEN=$(./target/release/vaultnest --server http://127.0.0.1:8080 login --username alice)

export VAULTNEST_TOKEN="$TOKEN"
export VAULTNEST_MASTER_PASSWORD="my-master-password"

./target/release/vaultnest add github --secret ghp_xxx
./target/release/vaultnest list
./target/release/vaultnest get github
./target/release/vaultnest remove github
```

Use `--secret-env ENV_NAME` to read a secret from an environment variable.

## CLI

| Command | Description |
| --- | --- |
| `serve --listen ADDR --db PATH` | Run HTTP server |
| `register --username NAME` | Register user (reads `VAULTNEST_AUTH_PASSWORD`) |
| `login --username NAME` | Login and print bearer token |
| `logout` | Invalidate the current bearer token |
| `change-auth-password` | Change the server auth password (current from `VAULTNEST_AUTH_PASSWORD`, new from `VAULTNEST_NEW_AUTH_PASSWORD`) and revoke all sessions |
| `delete-account` | Delete the account, vault and all sessions (requires bearer token and `VAULTNEST_AUTH_PASSWORD`) |
| `rekey` | Re-encrypt the vault with `VAULTNEST_NEW_MASTER_PASSWORD` |
| `list` | List entry names |
| `get NAME` | Print a secret |
| `add NAME --secret VALUE` / `--secret-env ENV` | Add or replace entry |
| `remove NAME` | Remove entry |

## HTTP API

| Method | Path | Description |
| --- | --- | --- |
| GET | `/health` | Health check |
| POST | `/api/register` | Register user |
| POST | `/api/login` | Get bearer token |
| POST | `/api/logout` | Invalidate bearer token |
| POST | `/api/change-password` | Change auth password (`current_auth_password`, `new_auth_password`); revokes all sessions |
| DELETE | `/api/account` | Delete account and vault (JSON body `auth_password`) |
| GET | `/api/vault` | Fetch encrypted vault |
| PUT | `/api/vault` | Save vault with `base_version` |

## Security

- Master password is never sent to the server or logged.
- Use TLS/reverse proxy and protect the SQLite file.
- Losing the master password means losing the vault.
- `vaultnest rekey` re-encrypts the vault with a new master password and fresh salt.
- `change-auth-password` verifies the current auth password, stores a new Argon2id salt and hash, and revokes every session for the user (including the caller's). Log in again afterward; the master password and encrypted vault are unchanged.
- `delete-account` requires a valid bearer token plus the current auth password and permanently deletes the user, all sessions and the encrypted vault.
- Use `--new-auth-password-env ENV` (or `--auth-password-env ENV`) to read passwords from variables other than the defaults instead of passing them on the command line.
- Not security-audited; review the crypto code before production use.

## Limitations

- Custom protocol; not Bitwarden-compatible.
- One vault per user; no organizations, attachments, TOTP, WebAuthn or recovery.
- No SSE/WebSocket notifications or background sync.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

AGPL-3.0-only. See [`LICENSE`](LICENSE).
