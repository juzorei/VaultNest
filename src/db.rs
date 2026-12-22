use crate::crypto::{b64_decode, b64_encode, derive_key, random_bytes, token_encode, SALT_LEN};
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    auth_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vaults (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    salt TEXT NOT NULL,
    nonce TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);
"#;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct VaultBlob {
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
    pub version: i64,
}

#[derive(Clone, Debug)]
pub struct Conflict {
    pub current_version: i64,
}

impl std::fmt::Display for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "vault version conflict (current version {})",
            self.current_version
        )
    }
}

impl std::error::Error for Conflict {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountError {
    InvalidPassword,
    InvalidNewPassword(String),
}

impl std::fmt::Display for AccountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AccountError::InvalidPassword => write!(f, "invalid auth password"),
            AccountError::InvalidNewPassword(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for AccountError {}

#[derive(Clone)]
pub struct ServerDb {
    conn: Arc<Mutex<Connection>>,
}

impl ServerDb {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path).context("failed to open SQLite database")?;
        Self::configure(&conn)?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate()?;
        Ok(db)
    }

    #[allow(dead_code)]
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("failed to open in-memory SQLite")?;
        Self::configure(&conn)?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate()?;
        Ok(db)
    }

    fn configure(conn: &Connection) -> Result<()> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(Duration::from_secs(5))?;
        Ok(())
    }

    fn migrate(&self) -> Result<()> {
        let conn = self.lock()?;
        conn.execute_batch(SCHEMA)?;
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| anyhow!("database mutex poisoned"))
    }

    pub fn register(&self, username: &str, auth_password: &str) -> Result<i64> {
        let username = username.trim();
        if username.len() < 2 || username.len() > 64 {
            return Err(anyhow!("username must be 2..=64 characters"));
        }
        if auth_password.len() < 8 {
            return Err(anyhow!("auth password must be at least 8 characters"));
        }
        let auth_hash = hash_auth_password(auth_password)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO users(username, auth_hash, created_at) VALUES (?1, ?2, ?3)",
            params![username, auth_hash, now_iso()],
        )
        .map_err(|err| {
            if err.to_string().contains("UNIQUE") {
                anyhow!("username already exists")
            } else {
                anyhow!("failed to register user: {err}")
            }
        })?;
        Ok(conn.last_insert_rowid())
    }

    pub fn login(&self, username: &str, auth_password: &str) -> Result<String> {
        let conn = self.lock()?;
        let row: Option<(i64, String)> = conn
            .query_row(
                "SELECT id, auth_hash FROM users WHERE username = ?1",
                params![username.trim()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((user_id, auth_hash)) = row else {
            return Err(anyhow!("invalid username or password"));
        };
        if !verify_auth_password(&auth_hash, auth_password)? {
            return Err(anyhow!("invalid username or password"));
        }
        let token_bytes = random_bytes::<32>();
        let token = token_encode(&token_bytes);
        let token_hash = hash_token(&token);
        conn.execute(
            "INSERT INTO sessions(token_hash, user_id, created_at) VALUES (?1, ?2, ?3)",
            params![token_hash, user_id, now_iso()],
        )?;
        Ok(token)
    }

    pub fn user_for_token(&self, token: &str) -> Result<Option<i64>> {
        let conn = self.lock()?;
        let user_id: Option<i64> = conn
            .query_row(
                "SELECT user_id FROM sessions WHERE token_hash = ?1",
                params![hash_token(token)],
                |row| row.get(0),
            )
            .optional()?;
        Ok(user_id)
    }

    #[allow(dead_code)]
    pub fn logout(&self, token: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?1",
            params![hash_token(token)],
        )?;
        Ok(())
    }

    /// Revoke every session belonging to `user_id`.
    #[allow(dead_code)]
    pub fn revoke_user_sessions(&self, user_id: i64) -> Result<()> {
        let conn = self.lock()?;
        revoke_sessions(&conn, user_id)
    }

    /// Replace the user's auth password hash and revoke all of their sessions.
    pub fn change_auth_password(
        &self,
        user_id: i64,
        current_auth_password: &str,
        new_auth_password: &str,
    ) -> Result<()> {
        if new_auth_password.len() < 8 {
            return Err(AccountError::InvalidNewPassword(
                "new auth password must be at least 8 characters".into(),
            )
            .into());
        }
        if new_auth_password == current_auth_password {
            return Err(AccountError::InvalidNewPassword(
                "new auth password must differ from the current one".into(),
            )
            .into());
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let auth_hash = stored_auth_hash(&tx, user_id)?;
        let Some(auth_hash) = auth_hash else {
            return Err(AccountError::InvalidPassword.into());
        };
        if !verify_auth_password(&auth_hash, current_auth_password)? {
            return Err(AccountError::InvalidPassword.into());
        }
        let new_hash = hash_auth_password(new_auth_password)?;
        tx.execute(
            "UPDATE users SET auth_hash = ?1 WHERE id = ?2",
            params![new_hash, user_id],
        )?;
        revoke_sessions(&tx, user_id)?;
        tx.commit()?;
        Ok(())
    }

    /// Permanently delete the user, their sessions and their vault.
    pub fn delete_account(&self, user_id: i64, auth_password: &str) -> Result<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let auth_hash = stored_auth_hash(&tx, user_id)?;
        let Some(auth_hash) = auth_hash else {
            return Err(AccountError::InvalidPassword.into());
        };
        if !verify_auth_password(&auth_hash, auth_password)? {
            return Err(AccountError::InvalidPassword.into());
        }
        tx.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])?;
        tx.execute("DELETE FROM vaults WHERE user_id = ?1", params![user_id])?;
        tx.execute("DELETE FROM users WHERE id = ?1", params![user_id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_vault(&self, user_id: i64) -> Result<Option<VaultBlob>> {
        let conn = self.lock()?;
        let blob = conn
            .query_row(
                "SELECT salt, nonce, ciphertext, version FROM vaults WHERE user_id = ?1",
                params![user_id],
                |row| {
                    Ok(VaultBlob {
                        salt: row.get(0)?,
                        nonce: row.get(1)?,
                        ciphertext: row.get(2)?,
                        version: row.get(3)?,
                    })
                },
            )
            .optional()?;
        Ok(blob)
    }

    /// Save a vault blob if `base_version` matches the current version.
    /// Returns the new version, or `Conflict` when another device wrote first.
    pub fn put_vault(
        &self,
        user_id: i64,
        salt: &str,
        nonce: &str,
        ciphertext: &str,
        base_version: i64,
    ) -> Result<i64> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let current: Option<i64> = tx
            .query_row(
                "SELECT version FROM vaults WHERE user_id = ?1",
                params![user_id],
                |row| row.get(0),
            )
            .optional()?;
        let current_version = current.unwrap_or(0);
        if current_version != base_version {
            return Err(Conflict { current_version }.into());
        }
        let new_version = current_version + 1;
        tx.execute(
            r#"
            INSERT INTO vaults(user_id, salt, nonce, ciphertext, version, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(user_id) DO UPDATE SET
                salt = excluded.salt,
                nonce = excluded.nonce,
                ciphertext = excluded.ciphertext,
                version = excluded.version,
                updated_at = excluded.updated_at
            "#,
            params![user_id, salt, nonce, ciphertext, new_version, now_iso()],
        )?;
        tx.commit()?;
        Ok(new_version)
    }
}

fn hash_auth_password(auth_password: &str) -> Result<String> {
    let salt = random_bytes::<SALT_LEN>();
    let hash = derive_key(auth_password, &salt)?;
    Ok(format!("{}${}", b64_encode(&salt), b64_encode(&hash)))
}

fn verify_auth_password(auth_hash: &str, auth_password: &str) -> Result<bool> {
    let (salt_b64, hash_b64) = auth_hash
        .split_once('$')
        .ok_or_else(|| anyhow!("corrupt auth hash"))?;
    let salt = b64_decode(salt_b64)?;
    let expected = b64_decode(hash_b64)?;
    let actual = derive_key(auth_password, &salt)?;
    Ok(constant_time_eq(&expected, &actual))
}

fn stored_auth_hash(conn: &Connection, user_id: i64) -> Result<Option<String>> {
    let auth_hash = conn
        .query_row(
            "SELECT auth_hash FROM users WHERE id = ?1",
            params![user_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(auth_hash)
}

fn revoke_sessions(conn: &Connection, user_id: i64) -> Result<()> {
    conn.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])?;
    Ok(())
}

fn hash_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.iter().zip(b) {
        diff |= left ^ right;
    }
    diff == 0
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_login_and_authenticate() {
        let db = ServerDb::open_in_memory().unwrap();
        let user_id = db.register("alice", "password-123").unwrap();
        assert!(db.register("alice", "password-123").is_err());
        let token = db.login("alice", "password-123").unwrap();
        assert_eq!(db.user_for_token(&token).unwrap(), Some(user_id));
        assert!(db.login("alice", "wrong-password").is_err());
        db.logout(&token).unwrap();
        assert_eq!(db.user_for_token(&token).unwrap(), None);
    }

    #[test]
    fn vault_roundtrip_and_version_conflict() {
        let db = ServerDb::open_in_memory().unwrap();
        let user_id = db.register("bob", "password-123").unwrap();
        assert!(db.get_vault(user_id).unwrap().is_none());
        let v1 = db
            .put_vault(user_id, "salt", "nonce", "ciphertext-1", 0)
            .unwrap();
        assert_eq!(v1, 1);
        let blob = db.get_vault(user_id).unwrap().unwrap();
        assert_eq!(blob.version, 1);
        assert_eq!(blob.ciphertext, "ciphertext-1");
        let v2 = db
            .put_vault(user_id, "salt", "nonce", "ciphertext-2", 1)
            .unwrap();
        assert_eq!(v2, 2);
        let err = db
            .put_vault(user_id, "salt", "nonce", "stale", 1)
            .unwrap_err();
        let conflict = err.downcast_ref::<Conflict>().unwrap();
        assert_eq!(conflict.current_version, 2);
    }

    #[test]
    fn vaults_are_isolated_between_users() {
        let db = ServerDb::open_in_memory().unwrap();
        let a = db.register("alice", "password-123").unwrap();
        let b = db.register("bob", "password-456").unwrap();
        db.put_vault(a, "s", "n", "alice-data", 0).unwrap();
        assert!(db.get_vault(b).unwrap().is_none());
    }

    #[test]
    fn change_password_revokes_all_sessions() {
        let db = ServerDb::open_in_memory().unwrap();
        let user_id = db.register("alice", "password-123").unwrap();
        let token_one = db.login("alice", "password-123").unwrap();
        let token_two = db.login("alice", "password-123").unwrap();

        let err = db
            .change_auth_password(user_id, "wrong-password", "new-password-456")
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<AccountError>(),
            Some(&AccountError::InvalidPassword)
        );

        let err = db
            .change_auth_password(user_id, "password-123", "short")
            .unwrap_err();
        assert!(matches!(
            err.downcast_ref::<AccountError>(),
            Some(AccountError::InvalidNewPassword(_))
        ));

        let err = db
            .change_auth_password(user_id, "password-123", "password-123")
            .unwrap_err();
        assert!(matches!(
            err.downcast_ref::<AccountError>(),
            Some(AccountError::InvalidNewPassword(_))
        ));

        // Failed attempts leave the password and existing sessions untouched.
        assert_eq!(db.user_for_token(&token_one).unwrap(), Some(user_id));

        db.change_auth_password(user_id, "password-123", "new-password-456")
            .unwrap();
        assert_eq!(db.user_for_token(&token_one).unwrap(), None);
        assert_eq!(db.user_for_token(&token_two).unwrap(), None);
        assert!(db.login("alice", "password-123").is_err());
        let new_token = db.login("alice", "new-password-456").unwrap();
        assert_eq!(db.user_for_token(&new_token).unwrap(), Some(user_id));
    }

    #[test]
    fn revoke_user_sessions_only_affects_target_user() {
        let db = ServerDb::open_in_memory().unwrap();
        let alice = db.register("alice", "password-123").unwrap();
        let bob = db.register("bob", "password-456").unwrap();
        let alice_token = db.login("alice", "password-123").unwrap();
        let bob_token = db.login("bob", "password-456").unwrap();
        db.revoke_user_sessions(alice).unwrap();
        assert_eq!(db.user_for_token(&alice_token).unwrap(), None);
        assert_eq!(db.user_for_token(&bob_token).unwrap(), Some(bob));
    }

    #[test]
    fn delete_account_removes_vault_and_sessions() {
        let db = ServerDb::open_in_memory().unwrap();
        let user_id = db.register("carol", "password-123").unwrap();
        let token = db.login("carol", "password-123").unwrap();
        db.put_vault(user_id, "salt", "nonce", "ciphertext", 0)
            .unwrap();

        let err = db.delete_account(user_id, "wrong-password").unwrap_err();
        assert_eq!(
            err.downcast_ref::<AccountError>(),
            Some(&AccountError::InvalidPassword)
        );
        assert_eq!(db.user_for_token(&token).unwrap(), Some(user_id));
        assert!(db.get_vault(user_id).unwrap().is_some());

        db.delete_account(user_id, "password-123").unwrap();
        assert_eq!(db.user_for_token(&token).unwrap(), None);
        assert!(db.get_vault(user_id).unwrap().is_none());
        assert!(db.login("carol", "password-123").is_err());
    }
}
