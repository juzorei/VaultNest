use crate::crypto::{
    b64_decode, b64_encode, decrypt_json, derive_key, encrypt_json, random_bytes, SALT_LEN,
};
use anyhow::{anyhow, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultPayload {
    #[serde(default)]
    pub entries: BTreeMap<String, String>,
}

pub struct LoadedVault {
    pub entries: BTreeMap<String, String>,
    pub salt: String,
    pub version: i64,
}

fn http_client() -> Result<Client> {
    Client::builder()
        .user_agent(concat!("vaultnest/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .context("failed to build HTTP client")
}

fn endpoint(server: &str, path: &str) -> String {
    format!("{}{}", server.trim_end_matches('/'), path)
}

async fn error_from_response(response: reqwest::Response) -> anyhow::Error {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    let snippet: String = body.chars().take(500).collect();
    anyhow!("server returned {status}: {snippet}")
}

pub async fn register(server: &str, username: &str, auth_password: &str) -> Result<()> {
    let response = http_client()?
        .post(endpoint(server, "/api/register"))
        .json(&json!({"username": username, "auth_password": auth_password}))
        .send()
        .await
        .context("failed to reach server")?;
    if !response.status().is_success() {
        return Err(error_from_response(response).await);
    }
    Ok(())
}

pub async fn login(server: &str, username: &str, auth_password: &str) -> Result<String> {
    let response = http_client()?
        .post(endpoint(server, "/api/login"))
        .json(&json!({"username": username, "auth_password": auth_password}))
        .send()
        .await
        .context("failed to reach server")?;
    if !response.status().is_success() {
        return Err(error_from_response(response).await);
    }
    let value: Value = response.json().await.context("invalid login response")?;
    value
        .get("token")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow!("login response did not contain a token"))
}

pub fn new_salt() -> String {
    b64_encode(&random_bytes::<SALT_LEN>())
}

pub async fn logout(server: &str, token: &str) -> Result<()> {
    let response = http_client()?
        .post(endpoint(server, "/api/logout"))
        .bearer_auth(token)
        .send()
        .await
        .context("failed to reach server")?;
    if !response.status().is_success() {
        return Err(error_from_response(response).await);
    }
    Ok(())
}

pub async fn change_auth_password(
    server: &str,
    token: &str,
    current_auth_password: &str,
    new_auth_password: &str,
) -> Result<()> {
    let response = http_client()?
        .post(endpoint(server, "/api/change-password"))
        .bearer_auth(token)
        .json(&json!({
            "current_auth_password": current_auth_password,
            "new_auth_password": new_auth_password,
        }))
        .send()
        .await
        .context("failed to reach server")?;
    if !response.status().is_success() {
        return Err(error_from_response(response).await);
    }
    Ok(())
}

pub async fn delete_account(server: &str, token: &str, auth_password: &str) -> Result<()> {
    let response = http_client()?
        .delete(endpoint(server, "/api/account"))
        .bearer_auth(token)
        .json(&json!({ "auth_password": auth_password }))
        .send()
        .await
        .context("failed to reach server")?;
    if !response.status().is_success() {
        return Err(error_from_response(response).await);
    }
    Ok(())
}

fn vault_and_version(value: &Value) -> Result<Option<(&Value, i64)>> {
    let vault = value
        .get("vault")
        .context("vault response is missing vault")?;
    if vault.is_null() {
        return Ok(None);
    }
    let version = vault
        .get("version")
        .and_then(Value::as_i64)
        .filter(|v| *v > 0)
        .context("vault response requires a positive version")?;
    Ok(Some((vault, version)))
}

pub async fn load_vault(server: &str, token: &str, master_password: &str) -> Result<LoadedVault> {
    let response = http_client()?
        .get(endpoint(server, "/api/vault"))
        .bearer_auth(token)
        .send()
        .await
        .context("failed to reach server")?;
    if !response.status().is_success() {
        return Err(error_from_response(response).await);
    }
    let value: Value = response.json().await.context("invalid vault response")?;
    let Some((vault, version)) = vault_and_version(&value)? else {
        let salt = b64_encode(&random_bytes::<SALT_LEN>());
        return Ok(LoadedVault {
            entries: BTreeMap::new(),
            salt,
            version: 0,
        });
    };
    let salt = vault["salt"]
        .as_str()
        .ok_or_else(|| anyhow!("vault response is missing salt"))?;
    let nonce = vault["nonce"]
        .as_str()
        .ok_or_else(|| anyhow!("vault response is missing nonce"))?;
    let ciphertext = vault["ciphertext"]
        .as_str()
        .ok_or_else(|| anyhow!("vault response is missing ciphertext"))?;
    let salt_bytes = b64_decode(salt)?;
    let key = derive_key(master_password, &salt_bytes)?;
    let plaintext = decrypt_json(&key, nonce, ciphertext)?;
    let payload: VaultPayload =
        serde_json::from_value(plaintext).context("vault payload has unexpected shape")?;
    Ok(LoadedVault {
        entries: payload.entries,
        salt: salt.to_string(),
        version,
    })
}

pub async fn save_vault(
    server: &str,
    token: &str,
    master_password: &str,
    vault: &LoadedVault,
) -> Result<i64> {
    let salt_bytes = b64_decode(&vault.salt)?;
    let key = derive_key(master_password, &salt_bytes)?;
    let payload = VaultPayload {
        entries: vault.entries.clone(),
    };
    let value = serde_json::to_value(&payload)?;
    let (nonce, ciphertext) = encrypt_json(&key, &value)?;
    let response = http_client()?
        .put(endpoint(server, "/api/vault"))
        .bearer_auth(token)
        .json(&json!({
            "salt": vault.salt,
            "nonce": nonce,
            "ciphertext": ciphertext,
            "base_version": vault.version,
        }))
        .send()
        .await
        .context("failed to reach server")?;
    if response.status() == reqwest::StatusCode::CONFLICT {
        let body = response.text().await.unwrap_or_default();
        return Err(anyhow!(
            "vault was modified by another device: {body}. Pull the latest version and retry."
        ));
    }
    if !response.status().is_success() {
        return Err(error_from_response(response).await);
    }
    let value: Value = response.json().await.context("invalid save response")?;
    value
        .get("version")
        .and_then(Value::as_i64)
        .ok_or_else(|| anyhow!("save response did not contain a version"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_null_means_empty_vault() {
        assert!(vault_and_version(&json!({"vault":null})).unwrap().is_none());
        for malformed in [
            json!({}),
            json!(null),
            json!({"status":"ok"}),
            json!({"vault":{}}),
            json!({"vault":{"version":0}}),
            json!({"vault":{"version":-1}}),
            json!({"vault":{"version":"1"}}),
        ] {
            assert!(vault_and_version(&malformed).is_err(), "{malformed}");
        }
        let value = json!({"vault":{"version":17}});
        assert_eq!(vault_and_version(&value).unwrap().unwrap().1, 17);
    }

    #[test]
    fn payload_roundtrip() {
        let mut entries = BTreeMap::new();
        entries.insert("github".to_string(), "token".to_string());
        let payload = VaultPayload { entries };
        let json = serde_json::to_string(&payload).unwrap();
        let parsed: VaultPayload = serde_json::from_str(&json).unwrap();
        assert_eq!(
            parsed.entries.get("github").map(String::as_str),
            Some("token")
        );
    }

    #[test]
    fn endpoint_handles_trailing_slash() {
        assert_eq!(
            endpoint("http://127.0.0.1:8080/", "/api/vault"),
            "http://127.0.0.1:8080/api/vault"
        );
    }
}
