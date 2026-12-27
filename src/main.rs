mod client;
mod crypto;
mod db;
mod server;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use db::ServerDb;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "vaultnest",
    version,
    about = "Self-hosted end-to-end encrypted secrets sync"
)]
struct Cli {
    /// Server URL for client commands.
    #[arg(long, global = true, default_value = "http://127.0.0.1:8080")]
    server: String,

    /// Bearer token for client commands (or VAULTNEST_TOKEN).
    #[arg(long, global = true, env = "VAULTNEST_TOKEN")]
    token: Option<String>,

    /// Environment variable holding the master password (client-side encryption key).
    #[arg(long, global = true, default_value = "VAULTNEST_MASTER_PASSWORD")]
    master_password_env: String,

    /// Environment variable holding the server authentication password.
    #[arg(long, global = true, default_value = "VAULTNEST_AUTH_PASSWORD")]
    auth_password_env: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the HTTP server.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
        #[arg(long, default_value = "data/vaultnest.db")]
        db: PathBuf,
    },
    /// Register a new user.
    Register {
        #[arg(long)]
        username: String,
    },
    /// Log in and print a bearer token.
    Login {
        #[arg(long)]
        username: String,
    },
    /// Invalidate the current bearer token.
    Logout,
    /// Change the server authentication password and revoke all sessions.
    ChangeAuthPassword {
        /// Environment variable holding the new server authentication password.
        #[arg(long, default_value = "VAULTNEST_NEW_AUTH_PASSWORD")]
        new_auth_password_env: String,
    },
    /// Delete the account together with its vault and all sessions.
    DeleteAccount,
    /// Re-encrypt the vault with a new master password.
    Rekey {
        /// Environment variable holding the new master password.
        #[arg(long, default_value = "VAULTNEST_NEW_MASTER_PASSWORD")]
        new_master_password_env: String,
    },
    /// List entry names in the vault.
    List,
    /// Print an entry's secret.
    Get { name: String },
    /// Add or replace an entry.
    Add {
        #[arg(value_parser = parse_entry_name)]
        name: String,
        #[arg(long)]
        secret: Option<String>,
        #[arg(long)]
        secret_env: Option<String>,
    },
    /// Remove an entry.
    Remove { name: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    let Cli {
        server,
        token,
        master_password_env,
        auth_password_env,
        command,
    } = Cli::parse();
    init_tracing();

    match command {
        Command::Serve { listen, db } => {
            let db = Arc::new(ServerDb::open(&db)?);
            let listener = tokio::net::TcpListener::bind(&listen)
                .await
                .with_context(|| format!("failed to bind {listen}"))?;
            info!("VaultNest listening on http://{}", listener.local_addr()?);
            axum::serve(listener, server::router(db))
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
                .context("HTTP server failed")?;
        }
        Command::Register { username } => {
            let password = read_env(&auth_password_env)?;
            client::register(&server, &username, &password).await?;
            println!("registered {username}");
        }
        Command::Login { username } => {
            let password = read_env(&auth_password_env)?;
            let token = client::login(&server, &username, &password).await?;
            println!("{token}");
        }
        Command::Logout => {
            let token = require_token(&token)?;
            client::logout(&server, &token).await?;
            println!("logged out");
        }
        Command::ChangeAuthPassword {
            new_auth_password_env,
        } => {
            let token = require_token(&token)?;
            let current_password = read_env(&auth_password_env)?;
            let new_password = read_env(&new_auth_password_env)?;
            if new_password == current_password {
                return Err(anyhow!(
                    "new auth password must differ from the current auth password"
                ));
            }
            client::change_auth_password(&server, &token, &current_password, &new_password).await?;
            println!(
                "auth password changed; all sessions have been revoked. Log in again to get a new token"
            );
        }
        Command::DeleteAccount => {
            let token = require_token(&token)?;
            let password = read_env(&auth_password_env)?;
            client::delete_account(&server, &token, &password).await?;
            println!("account deleted; all sessions and vault data removed");
        }
        Command::Rekey {
            new_master_password_env,
        } => {
            let (token, old_master) = client_credentials(&token, &master_password_env)?;
            let new_master = read_env(&new_master_password_env)?;
            if new_master == old_master {
                return Err(anyhow!(
                    "new master password must differ from the current one"
                ));
            }
            let old_vault = client::load_vault(&server, &token, &old_master).await?;
            let new_vault = client::LoadedVault {
                entries: old_vault.entries,
                salt: client::new_salt(),
                version: old_vault.version,
            };
            let version = client::save_vault(&server, &token, &new_master, &new_vault).await?;
            println!(
                "rekeyed vault (version {version}); update {master_password_env} to the new master password"
            );
        }
        Command::List => {
            let (token, master) = client_credentials(&token, &master_password_env)?;
            let vault = client::load_vault(&server, &token, &master).await?;
            if vault.entries.is_empty() {
                println!("(empty vault)");
            } else {
                for name in vault.entries.keys() {
                    println!("{}", display_name(name));
                }
            }
        }
        Command::Get { name } => {
            let (token, master) = client_credentials(&token, &master_password_env)?;
            let vault = client::load_vault(&server, &token, &master).await?;
            let secret = vault
                .entries
                .get(&name)
                .ok_or_else(|| anyhow!("entry {name:?} not found"))?;
            println!("{secret}");
        }
        Command::Add {
            name,
            secret,
            secret_env,
        } => {
            let (token, master) = client_credentials(&token, &master_password_env)?;
            let value = match (secret, secret_env) {
                (Some(value), _) => value,
                (None, Some(env_name)) => read_env(&env_name)?,
                (None, None) => {
                    return Err(anyhow!(
                        "provide --secret or --secret-env ENV_NAME for entry {name:?}"
                    ))
                }
            };
            let mut vault = client::load_vault(&server, &token, &master).await?;
            vault.entries.insert(name.clone(), value);
            let version = client::save_vault(&server, &token, &master, &vault).await?;
            println!("saved {name:?} (vault version {version})");
        }
        Command::Remove { name } => {
            let (token, master) = client_credentials(&token, &master_password_env)?;
            let mut vault = client::load_vault(&server, &token, &master).await?;
            if vault.entries.remove(&name).is_none() {
                return Err(anyhow!("entry {name:?} not found"));
            }
            let version = client::save_vault(&server, &token, &master, &vault).await?;
            println!("removed {name:?} (vault version {version})");
        }
    }
    Ok(())
}

fn valid_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name != "(empty vault)"
        && !name
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
}

fn parse_entry_name(name: &str) -> Result<String, String> {
    if !valid_name(name) {
        return Err("use a nonblank, single-line entry name without control characters; '(empty vault)' is reserved".into());
    }
    Ok(name.to_owned())
}

fn display_name(name: &str) -> String {
    if !valid_name(name) || name.starts_with('"') || name.trim() != name {
        format!("{name:?}")
    } else {
        name.to_owned()
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

fn read_env(name: &str) -> Result<String> {
    let value =
        std::env::var(name).with_context(|| format!("environment variable {name} is not set"))?;
    if value.is_empty() {
        return Err(anyhow!("environment variable {name} is empty"));
    }
    Ok(value)
}

fn require_token(token: &Option<String>) -> Result<String> {
    token
        .clone()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow!("provide --token or set VAULTNEST_TOKEN"))
}

fn client_credentials(token: &Option<String>, master_env: &str) -> Result<(String, String)> {
    let token = require_token(token)?;
    let master = read_env(master_env)?;
    Ok((token, master))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_rejects_ambiguous_names_but_legacy_entries_remain_addressable() {
        for name in ["", "  ", "two\nlines", "a\rb", "a\tb", "(empty vault)"] {
            assert!(
                Cli::try_parse_from(["vaultnest", "add", name]).is_err(),
                "{name:?}"
            );
            for operation in ["get", "remove"] {
                assert!(Cli::try_parse_from(["vaultnest", operation, name]).is_ok());
            }
        }
        assert!(Cli::try_parse_from(["vaultnest", "add", "Рабочий проект"]).is_ok());
    }

    #[test]
    fn list_distinguishes_names_with_outer_whitespace_without_renaming() {
        for name in ["work ", " work", "Проект\u{a0}", "\u{3000}東京"] {
            assert_eq!(parse_entry_name(name).unwrap(), name);
            let rendered = display_name(name);
            assert!(rendered.starts_with('"') && rendered.ends_with('"'));
            assert_ne!(rendered, display_name(name.trim()));
        }
        assert_eq!(display_name("work "), "\"work \"");
        assert_eq!(display_name("my work"), "my work");
    }

    #[test]
    fn legacy_names_do_not_create_extra_rows_or_look_empty() {
        for name in ["", "two\nlines", "(empty vault)", "a\rb", "\"quoted\""] {
            let rendered = display_name(name);
            assert_eq!(rendered.lines().count(), 1);
            assert_ne!(rendered, "(empty vault)");
            assert_ne!(rendered, name);
        }
        assert_eq!(display_name("Рабочий проект"), "Рабочий проект");
    }

    #[test]
    fn cli_parses_change_auth_password_command() {
        let cli = Cli::try_parse_from([
            "vaultnest",
            "--token",
            "tok",
            "--auth-password-env",
            "CURRENT_PW",
            "change-auth-password",
            "--new-auth-password-env",
            "NEW_PW",
        ])
        .unwrap();
        assert_eq!(cli.token.as_deref(), Some("tok"));
        assert_eq!(cli.auth_password_env, "CURRENT_PW");
        match cli.command {
            Command::ChangeAuthPassword {
                new_auth_password_env,
            } => assert_eq!(new_auth_password_env, "NEW_PW"),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn cli_change_auth_password_defaults() {
        let cli = Cli::try_parse_from(["vaultnest", "change-auth-password"]).unwrap();
        assert_eq!(cli.auth_password_env, "VAULTNEST_AUTH_PASSWORD");
        match cli.command {
            Command::ChangeAuthPassword {
                new_auth_password_env,
            } => assert_eq!(new_auth_password_env, "VAULTNEST_NEW_AUTH_PASSWORD"),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn cli_parses_delete_account_command() {
        let cli = Cli::try_parse_from([
            "vaultnest",
            "--server",
            "http://example.test:9000",
            "--token",
            "tok",
            "delete-account",
        ])
        .unwrap();
        assert_eq!(cli.server, "http://example.test:9000");
        assert_eq!(cli.token.as_deref(), Some("tok"));
        assert!(matches!(cli.command, Command::DeleteAccount));
    }
}
