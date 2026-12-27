# <img src="assets/orbit.svg" width="34" height="34" alt="" align="absmiddle"> VaultNest

[![CI](https://github.com/juzorei/VaultNest/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/juzorei/VaultNest/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/juzorei/VaultNest?display_name=tag)](https://github.com/juzorei/VaultNest/releases)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](https://www.rust-lang.org/)

Self-hosted end-to-end encrypted secrets sync in Rust. The server stores only encrypted vault blobs and account metadata; the master password and derived encryption keys never leave the client.

## Features

- End-to-end encryption: Argon2id key derivation and XChaCha20-Poly1305 authenticated encryption on the client. The server stores the vault as `salt`, `nonce`, `ciphertext`, `version` and `updated_at`; it never sees plaintext entries.
- Separate credentials: a server login password (hashed with Argon2id at rest) and a client-side master password that is never sent to the server.
- Optimistic versioning: every write carries `base_version`; stale writes receive `409 Conflict` instead of silently overwriting another device.
- Single-binary server and CLI client backed by one SQLite database (SQLite is bundled).
- Account lifecycle: logout, server auth password change with full session revocation, vault rekey and account deletion.
- Prebuilt Linux and Windows x86_64 archives on GitHub Releases, plus a CI workflow that runs on Linux and Windows.

## Installation

### Prebuilt binaries

Each [GitHub Release](https://github.com/juzorei/VaultNest/releases) publishes:

- `vaultnest-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` for Linux x86_64
- `vaultnest-vX.Y.Z-x86_64-pc-windows-msvc.zip` for Windows x86_64
- `vaultnest-vX.Y.Z-SHA256SUMS.txt` with SHA-256 checksums for the archives

Archives contain the `vaultnest` binary (`vaultnest.exe` on Windows), `README.md`, `LICENSE` and `CHANGELOG.md`. SQLite is compiled into the binary and outbound HTTPS uses rustls, so no system SQLite or OpenSSL installation is required.

Runtime requirements:

- Linux: x86_64 with glibc 2.35 or newer (Ubuntu 22.04+, Debian 12+, RHEL 9+, Fedora 36+). Release binaries are built on Ubuntu 22.04.
- Windows: 64-bit Windows 10 or 11 with the Microsoft Visual C++ Redistributable (x64, 2015-2022) providing `VCRUNTIME140.dll`; it is included with many installed applications.

#### Linux

```bash
VERSION=1.0.0
ARCHIVE="vaultnest-v${VERSION}-x86_64-unknown-linux-gnu.tar.gz"
BASE="https://github.com/juzorei/VaultNest/releases/download/v${VERSION}"

curl -fLO "${BASE}/${ARCHIVE}"
curl -fLO "${BASE}/vaultnest-v${VERSION}-SHA256SUMS.txt"
sha256sum -c "vaultnest-v${VERSION}-SHA256SUMS.txt" --ignore-missing

tar -xzf "${ARCHIVE}"
sudo install -m 0755 "vaultnest-v${VERSION}-x86_64-unknown-linux-gnu/vaultnest" /usr/local/bin/vaultnest
vaultnest --version
```

#### Windows

Run from PowerShell:

```powershell
$Version = "1.0.0"
$Archive = "vaultnest-v$Version-x86_64-pc-windows-msvc.zip"
$Base = "https://github.com/juzorei/VaultNest/releases/download/v$Version"

Invoke-WebRequest "$Base/$Archive" -OutFile $Archive
Invoke-WebRequest "$Base/vaultnest-v$Version-SHA256SUMS.txt" -OutFile "vaultnest-v$Version-SHA256SUMS.txt"

$Expected = ((Select-String -Path "vaultnest-v$Version-SHA256SUMS.txt" -SimpleMatch $Archive).Line -split "\s+")[0]
$Actual = (Get-FileHash $Archive -Algorithm SHA256).Hash.ToLower()
if ($Actual -ne $Expected) { throw "SHA256 mismatch for $Archive" }

Expand-Archive $Archive -DestinationPath .
.\vaultnest-v$Version-x86_64-pc-windows-msvc\vaultnest.exe --version
```

### Build from source

Requires a stable Rust toolchain and a C compiler (for the bundled SQLite; for example `build-essential` on Linux or the MSVC build tools on Windows).

```bash
git clone https://github.com/juzorei/VaultNest.git
cd VaultNest
cargo build --release --locked
```

The binary is written to `target/release/vaultnest` (`target\release\vaultnest.exe` on Windows).

## Quick start

Start the server. The default listen address is `127.0.0.1:8080` and the database directory is created automatically:

```bash
vaultnest serve --listen 127.0.0.1:8080 --db data/vaultnest.db
```

In a second terminal, register and log in. `login` prints the bearer token to standard output, so it can be captured into an environment variable. Use values that are at least 8 bytes for the server login password and choose a different master password:

```bash
export VAULTNEST_AUTH_PASSWORD="server-login-password"
vaultnest register --username alice
export VAULTNEST_TOKEN="$(vaultnest login --username alice)"
export VAULTNEST_MASTER_PASSWORD="my-master-password"

export GITHUB_TOKEN="ghp_example"
vaultnest add github --secret-env GITHUB_TOKEN
vaultnest list
vaultnest get github
vaultnest remove github
```

The client commands use `http://127.0.0.1:8080` by default. Pass `--server URL` to each client command when connecting to another server, for example `vaultnest --server https://vault.example.com list`.

## CLI

### Global options

| Option | Environment | Default | Description |
| --- | --- | --- | --- |
| `--server URL` | - | `http://127.0.0.1:8080` | Base URL of the VaultNest server for client commands |
| `--token TOKEN` | `VAULTNEST_TOKEN` | - | Bearer token for authenticated client commands |
| `--master-password-env NAME` | - | `VAULTNEST_MASTER_PASSWORD` | Name of the environment variable that holds the client master password |
| `--auth-password-env NAME` | - | `VAULTNEST_AUTH_PASSWORD` | Name of the environment variable that holds the server auth password |

`--token` takes precedence over `VAULTNEST_TOKEN` when both are set.

### Commands

| Command | Description |
| --- | --- |
| `serve [--listen ADDR] [--db PATH]` | Run the HTTP server (defaults: `127.0.0.1:8080`, `data/vaultnest.db`). Stops gracefully on Ctrl-C. |
| `register --username NAME` | Register a user using the auth password from `VAULTNEST_AUTH_PASSWORD` (or `--auth-password-env`). Usernames are trimmed and must be 2-64 bytes; auth passwords must be at least 8 bytes. |
| `login --username NAME` | Verify the auth password from the environment and print a new bearer token. |
| `logout` | Invalidate the current bearer token. |
| `change-auth-password [--new-auth-password-env NAME]` | Change the server auth password using the current password from `VAULTNEST_AUTH_PASSWORD` and the new password from `VAULTNEST_NEW_AUTH_PASSWORD` (or the named variable). The new password must be at least 8 bytes and differ from the current one. Revokes every session for the user, including the caller's. |
| `delete-account` | Permanently delete the account, its vault and all sessions. Requires a valid bearer token and the current auth password from the environment. There is no confirmation prompt. |
| `rekey [--new-master-password-env NAME]` | Re-encrypt the vault with the new master password from `VAULTNEST_NEW_MASTER_PASSWORD` (or the named variable) and a fresh salt. Requires a valid bearer token and the current master password from the environment. |
| `list` | Print entry names, one per line (sorted); prints `(empty vault)` when the vault has no entries. |
| `get NAME` | Print an entry's secret to standard output. |
| `add NAME --secret VALUE` / `add NAME --secret-env ENV_NAME` | Add or replace an entry and save the vault. If both are provided, `--secret` is used. |
| `remove NAME` | Remove an entry and save the vault; fails if the entry does not exist. |

Server auth and master passwords are read only from environment variables (or the variables named by the `*-env` options), never as command-line values. `--secret VALUE` is the one way to pass a stored secret on the command line and exposes it to shell history and process listings; prefer `--secret-env`. Empty environment variables are rejected.

Entry names for `add` must not be blank, contain control characters or line breaks, or equal `(empty vault)`. `list` quotes and escapes ambiguous legacy names, names with leading or trailing whitespace, and names starting with a double quote. Use the original name with `get` or `remove`.

### Environment variables

| Variable | Used by | Purpose |
| --- | --- | --- |
| `VAULTNEST_AUTH_PASSWORD` | `register`, `login`, `change-auth-password` (current), `delete-account` | Server authentication password |
| `VAULTNEST_NEW_AUTH_PASSWORD` | `change-auth-password` | New server authentication password |
| `VAULTNEST_MASTER_PASSWORD` | `list`, `get`, `add`, `remove`, `rekey` (current) | Client-side master password |
| `VAULTNEST_NEW_MASTER_PASSWORD` | `rekey` | New client-side master password |
| `VAULTNEST_TOKEN` | All authenticated commands | Bearer token (alternative to `--token`) |
| `RUST_LOG` | All commands (notably `serve`) | Tracing filter; defaults to `info` |

## Security model

### What the server sees

VaultNest is end-to-end encrypted: plaintext entry names, secrets and the master password are handled only by the CLI client. The SQLite database stores:

- Account metadata: `username`, `created_at`, and an Argon2id hash of `auth_password` (a random 16-byte salt and a 32-byte hash, standard base64, separated by `$`).
- Session metadata: the SHA-256 hash of each bearer token and `created_at`. The raw token is 32 random bytes from the OS RNG, returned once by `POST /api/login`, and never persisted by the server.
- Vault data: `salt` (16 random bytes, standard base64), `nonce` (24 random bytes, standard base64), `ciphertext` (XChaCha20-Poly1305 output including the 16-byte tag, standard base64), `version` and `updated_at`.
- Network metadata visible to the server process: client IP address and port, request timing, and ciphertext size.

The server does not receive the master password, derived vault keys, plaintext entry names or secret values. `auth_password` is sent to the server for registration, login, password change and account deletion; it is distinct from the master password and is hashed with Argon2id before storage. Use TLS when traffic crosses an untrusted network.

### Cryptography

- Vault key derivation: Argon2id (version 0x13) with 19 MiB memory (19456 KiB), 2 iterations, 1 lane and a 32-byte output. The client generates a fresh 16-byte salt from the OS RNG when a vault is first created and on every `rekey`.
- Vault encryption: XChaCha20-Poly1305 with a fresh 24-byte nonce from the OS RNG for every save. The plaintext is the JSON document `{"entries":{"<name>":"<secret>"}}`; the stored ciphertext includes the 16-byte Poly1305 authentication tag. No additional authenticated data (AAD) is used.
- Decryption fails with an error when the master password is wrong, or when the salt, nonce or ciphertext is corrupted or tampered with.
- Server authentication: `auth_password` is hashed with Argon2id using a separate random 16-byte salt per account (same parameters) and compared in constant time.

### Sessions and account operations

- `POST /api/login` verifies `auth_password` and returns a random 256-bit bearer token encoded as unpadded base64url. The server stores only its SHA-256 hash. Tokens do not expire and remain valid until logout, an auth password change or account deletion.
- Every vault and account endpoint authenticates the bearer token and operates only on the user that owns the session.
- `logout` invalidates only the token presented with the request.
- `change-auth-password` requires a valid token and the current auth password. It rejects a new password shorter than 8 bytes or identical to the current one, replaces the stored hash in a transaction and revokes every session for the user, including the caller's session. The master password and encrypted vault are unchanged; log in again to obtain a new token.
- `delete-account` requires a valid token and the current auth password, then deletes the user, all sessions and the vault in a single transaction. The deletion is permanent.

### Vault updates and rekeying

- `PUT /api/vault` carries `base_version`. The server accepts the write only when `base_version` equals the current version (`0` when no vault exists), then increments the version and returns it. A stale `base_version` receives `409 Conflict`. The CLI reports the current version when available and does not retry. Run `vaultnest list` against the same server, review the latest entries, and repeat the change only if it still applies.
- Normal saves (`add`, `remove`) reuse the stored salt and generate a fresh nonce.
- `rekey` downloads and decrypts the vault with the current master password, generates a fresh 16-byte salt, re-encrypts the entries with a key derived from the new master password, and writes the blob using the version fetched for the update. On success the old master password no longer decrypts the vault; on a version conflict nothing is changed. The command does not modify the environment, so update `VAULTNEST_MASTER_PASSWORD` (or the configured variable) to the new master password afterwards.

### Threat model and caveats

- The built-in server speaks plain HTTP. Terminate TLS at a reverse proxy (or keep traffic on localhost or a trusted network) so auth passwords, bearer tokens and encrypted blobs are not exposed in transit.
- The server is trusted to enforce authentication and version checks and to return stored blobs unmodified. A malicious or compromised server can withhold, delete or roll back vault data by serving an older valid ciphertext with its old version; rollback is not detected because the version is not cryptographically bound to the ciphertext. It can also observe account metadata, session metadata, ciphertext sizes and request timing. It cannot read plaintext entries without guessing the master password; Argon2id slows offline guessing.
- There is no rate limiting, login lockout, session expiry or audit logging. Protect the SQLite database file and any backups.
- Losing the master password means losing the vault; there is no recovery mechanism.
- The code has not been independently security-audited.

## HTTP API

API responses are JSON, and request bodies are JSON where required. Authenticated endpoints require the header `Authorization: Bearer <token>`. Handler errors return `{"error": "message"}` with the listed status code; malformed or missing JSON on `/api/register`, `/api/login` and `PUT /api/vault` is rejected by the Axum extractor with its default 4xx response.

| Method | Path | Auth | Request body | Success response |
| --- | --- | --- | --- | --- |
| GET | `/health` | No | - | `200 {"status":"ok"}` |
| POST | `/api/register` | No | `{"username","auth_password"}` | `201 {"status":"ok"}` |
| POST | `/api/login` | No | `{"username","auth_password"}` | `200 {"token":"<token>"}` |
| POST | `/api/logout` | Bearer | - | `200 {"status":"ok"}` |
| POST | `/api/change-password` | Bearer | `{"current_auth_password","new_auth_password"}` | `200 {"status":"ok"}` |
| DELETE | `/api/account` | Bearer | `{"auth_password"}` | `200 {"status":"deleted"}` |
| GET | `/api/vault` | Bearer | - | `200 {"vault":null}` or `200 {"vault":{"salt","nonce","ciphertext","version"}}` |
| PUT | `/api/vault` | Bearer | `{"salt","nonce","ciphertext","base_version"}` | `200 {"version":<new version>}` |

Status codes and validation:

- `POST /api/register`: `409` when the username already exists; `400` for a username outside 2-64 trimmed bytes or an auth password shorter than 8 bytes.
- `POST /api/login`: `401` for an unknown username or wrong auth password.
- `POST /api/logout`: `401` for a missing, invalid or already revoked token.
- `POST /api/change-password`: `400` when the new password is shorter than 8 bytes, equals the current password or is malformed; `401` for a missing/invalid token or wrong current password.
- `DELETE /api/account`: `400` for malformed or missing JSON; `401` for a missing/invalid token or wrong auth password.
- `GET /api/vault`: returns `{"vault": null}` when the user has not saved a vault.
- `PUT /api/vault`: `400` when `salt`, `nonce` or `ciphertext` is empty, `ciphertext` exceeds 4 MiB (4194304 bytes), or `base_version` is negative; `409` with `{"error":"vault version conflict (current version N)"}` when `base_version` is stale. A missing `base_version` defaults to `0`. The server treats the blob fields as opaque strings. The first successful write creates version 1; each successful write increments the version by 1.

## Limitations

- Custom HTTP/JSON protocol; other password manager clients cannot connect to the server.
- One vault per user, with flat entry names mapped to secret strings. No folders, organizations, sharing, attachments, TOTP, WebAuthn or account recovery.
- The CLI has no background sync, push notifications or merge. Each `add`, `remove` or `rekey` fetches and rewrites the whole vault; concurrent edits from another device result in a `409 Conflict` that must be retried manually after reloading the vault.
- `version` is per-vault and begins at 1 on the first save; there is no version history on the server. Only the latest ciphertext blob is retained.
- Vault uploads are capped at 4 MiB of encoded ciphertext and 5 MiB for the complete JSON request (`413` if exceeded). No separate per-entry limit applies. A client accepts an empty vault only on explicit `{"vault":null}`; a stored vault requires a positive version.
- Server sessions never expire. Revocation is limited to `logout` for one token, `change-auth-password` for all of a user's tokens, or `delete-account`.
- The built-in server is plain HTTP/1.1 only; TLS must be provided by a reverse proxy. There is no rate limiting, login lockout, access log or metrics endpoint.
- The server serializes database access through a single SQLite connection and is intended for a single server process.
- CLI only; there is no graphical interface or browser extension.
- Not security-audited.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

CI runs formatting, clippy and tests on Ubuntu and Windows with `--locked`.

## License

AGPL-3.0-only. See [`LICENSE`](LICENSE).
