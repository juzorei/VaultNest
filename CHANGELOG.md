# Changelog

All notable changes to VaultNest are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Keep the server response out of conflict messages, show the current version when available and explain how to review changes before retrying.
- Quote names with leading or trailing whitespace in `list` without changing stored keys.
- Accept the documented 4 MiB encoded vault field, with a separate 5 MiB request limit.
- Reject missing vault data and invalid versions instead of treating them as an empty vault.
- Prevent ambiguous new entry names and escape legacy names in `list`.

## [1.0.0] - 2026-12-23

First stable release.

### Added

- Single `vaultnest` binary with server and client modes:
  - `serve` HTTP server (Axum, HTTP/1.1) with `--listen` (default `127.0.0.1:8080`) and `--db` (default `data/vaultnest.db`), automatic data directory creation, SQLite WAL mode, foreign keys and graceful Ctrl-C shutdown.
  - Client commands `register`, `login`, `logout`, `change-auth-password`, `delete-account`, `rekey`, `list`, `get`, `add`, `remove`.
  - Global `--server` URL (default `http://127.0.0.1:8080`), `--token` / `VAULTNEST_TOKEN`, and configurable environment variable names for the master and auth passwords.
  - `add NAME --secret VALUE` and `add NAME --secret-env ENV_NAME` for supplying entry values.
- End-to-end encrypted vault:
  - Client-side Argon2id key derivation (Argon2id v0x13, 19 MiB memory, 2 iterations, 1 lane, 32-byte key) from the master password and a 16-byte random salt.
  - XChaCha20-Poly1305 encryption with a fresh 24-byte random nonce per save; the encrypted JSON payload is stored as base64 salt, nonce and ciphertext.
  - The server stores only salt, nonce, ciphertext, version and update timestamp for the vault; the master password and derived keys never leave the client.
  - `list`, `get`, `add` (insert or replace) and `remove` operate on the whole vault; entry names are printed sorted and an empty vault is reported explicitly.
- Authentication and account management:
  - Username registration (trimmed username 2-64 bytes) with an auth password (minimum 8 bytes); Argon2id password hashes use a per-account 16-byte salt and constant-time verification.
  - Login returns a random 256-bit bearer token (unpadded base64url); only SHA-256 token hashes are stored in SQLite.
  - `logout` invalidates the current token.
  - `change-auth-password` verifies the current password, enforces minimum length and difference from the current password, stores a new Argon2id hash and revokes all sessions for the user (including the caller) in one transaction.
  - `delete-account` verifies the current auth password and deletes the user, all sessions and the vault in one transaction.
  - `rekey` decrypts with the current master password, generates a fresh salt, re-encrypts with the new master password and saves with optimistic version checking.
- Optimistic concurrency:
  - `PUT /api/vault` accepts `base_version`; a missing value defaults to 0 and negative values are rejected.
  - The first write creates version 1; each successful write increments the version; stale writes return `409 Conflict` with the current version, and the client reports that the vault was modified and must be retried.
- HTTP API:
  - `GET /health`
  - `POST /api/register`, `POST /api/login`, `POST /api/logout`
  - `POST /api/change-password`, `DELETE /api/account`
  - `GET /api/vault`, `PUT /api/vault`
  - Validation of non-empty salt/nonce/ciphertext, a 4 MiB ciphertext size cap, and JSON error responses.
- Packaging, CI and documentation:
  - README with installation from prebuilt archives or source, CLI and HTTP API reference, cryptography and threat model, and limitations.
  - CI workflow running `cargo fmt`, `cargo clippy` and `cargo test` on Ubuntu and Windows with `--locked`.
  - Release workflow for `v*` tags that verifies the tag against `Cargo.toml`, builds Linux and Windows x86_64 binaries with `--locked --target`, packages archives with README/LICENSE/CHANGELOG, generates `vaultnest-vX.Y.Z-SHA256SUMS.txt`, and publishes a GitHub Release.
  - 20 tests covering Argon2id/XChaCha20-Poly1305 round trips and failure cases, vault payload/client helpers, SQLite account/session/vault behaviour and optimistic version conflicts, HTTP API flows, and CLI parsing.

### Security

- The master password, derived vault keys and plaintext entries stay client-side; the server stores vault blobs as opaque salt/nonce/ciphertext/version fields.
- Auth password hashing uses Argon2id with per-account salts and constant-time comparison; raw bearer tokens are never stored in the database.
- Account password change, session revocation and account deletion run in SQLite transactions; failed verification leaves credentials, sessions and vault data untouched.
- Vault writes enforce optimistic version checks to prevent silent overwrites.
- Prebuilt release archives are checksummed with SHA-256.
- Known limitations: the server speaks plain HTTP only (TLS must be provided by a reverse proxy); there is no rate limiting, login lockout, session expiry, audit logging or independent security audit; the version is not authenticated as AAD, so a compromised server can roll back vault data; losing the master password loses the vault.

[1.0.0]: https://github.com/juzorei/VaultNest/releases/tag/v1.0.0
