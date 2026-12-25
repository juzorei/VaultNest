use crate::db::{AccountError, Conflict, ServerDb};
use axum::{
    extract::{rejection::JsonRejection, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Clone)]
struct AppState {
    db: Arc<ServerDb>,
}

const MAX_CIPHERTEXT: usize = 4 * 1024 * 1024;
// Bound the full request separately from the encoded field and JSON metadata.
const MAX_VAULT_BODY: usize = MAX_CIPHERTEXT + 1024 * 1024;

pub fn router(db: Arc<ServerDb>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/register", post(register))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/change-password", post(change_password))
        .route("/api/account", delete(delete_account))
        .route(
            "/api/vault",
            get(get_vault)
                .put(put_vault)
                .layer(axum::extract::DefaultBodyLimit::max(MAX_VAULT_BODY)),
        )
        .with_state(AppState { db })
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }
    fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: message.into(),
        }
    }
    fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: message.into(),
        }
    }
    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(value: anyhow::Error) -> Self {
        Self::internal(value.to_string())
    }
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

#[derive(Debug, Deserialize)]
struct RegisterRequest {
    username: String,
    auth_password: String,
}

async fn register(
    State(state): State<AppState>,
    Json(request): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    match state.db.register(&request.username, &request.auth_password) {
        Ok(_) => Ok((StatusCode::CREATED, Json(json!({ "status": "ok" })))),
        Err(err) if err.to_string().contains("already exists") => {
            Err(ApiError::conflict("username already exists"))
        }
        Err(err) => Err(ApiError::bad_request(err.to_string())),
    }
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    username: String,
    auth_password: String,
}

async fn login(
    State(state): State<AppState>,
    Json(request): Json<LoginRequest>,
) -> Result<Json<Value>, ApiError> {
    match state.db.login(&request.username, &request.auth_password) {
        Ok(token) => Ok(Json(json!({ "token": token }))),
        Err(err) if err.to_string().contains("invalid username or password") => {
            Err(ApiError::unauthorized("invalid username or password"))
        }
        Err(err) => Err(ApiError::internal(err.to_string())),
    }
}

fn bearer_token(headers: &HeaderMap) -> Result<&str, ApiError> {
    let header = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("missing Authorization: Bearer <token>"))?;
    let token = header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
        .ok_or_else(|| ApiError::unauthorized("Authorization header must use Bearer token"))?;
    Ok(token.trim())
}

fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<i64, ApiError> {
    let token = bearer_token(headers)?;
    state
        .db
        .user_for_token(token)?
        .ok_or_else(|| ApiError::unauthorized("invalid or expired token"))
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let token = bearer_token(&headers)?;
    if state.db.user_for_token(token)?.is_none() {
        return Err(ApiError::unauthorized("invalid or expired token"));
    }
    state.db.logout(token)?;
    Ok(Json(json!({ "status": "ok" })))
}

fn account_error(err: anyhow::Error) -> ApiError {
    if let Some(account) = err.downcast_ref::<AccountError>() {
        match account {
            AccountError::InvalidPassword => ApiError::unauthorized(account.to_string()),
            AccountError::InvalidNewPassword(message) => ApiError::bad_request(message.clone()),
        }
    } else {
        ApiError::internal(err.to_string())
    }
}

#[derive(Debug, Deserialize)]
struct ChangePasswordRequest {
    current_auth_password: String,
    new_auth_password: String,
}

async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: Result<Json<ChangePasswordRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let user_id = authenticate(&state, &headers)?;
    let Json(request) = request.map_err(|err| ApiError::bad_request(err.body_text()))?;
    match state.db.change_auth_password(
        user_id,
        &request.current_auth_password,
        &request.new_auth_password,
    ) {
        Ok(()) => Ok(Json(json!({ "status": "ok" }))),
        Err(err) => Err(account_error(err)),
    }
}

#[derive(Debug, Deserialize)]
struct DeleteAccountRequest {
    auth_password: String,
}

async fn delete_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: Result<Json<DeleteAccountRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let user_id = authenticate(&state, &headers)?;
    let Json(request) = request.map_err(|err| ApiError::bad_request(err.body_text()))?;
    match state.db.delete_account(user_id, &request.auth_password) {
        Ok(()) => Ok(Json(json!({ "status": "deleted" }))),
        Err(err) => Err(account_error(err)),
    }
}

async fn get_vault(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user_id = authenticate(&state, &headers)?;
    let vault = state.db.get_vault(user_id)?;
    Ok(Json(json!({ "vault": vault })))
}

#[derive(Debug, Deserialize)]
struct PutVaultRequest {
    salt: String,
    nonce: String,
    ciphertext: String,
    #[serde(default)]
    base_version: i64,
}

async fn put_vault(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<PutVaultRequest>,
) -> Result<Json<Value>, ApiError> {
    let user_id = authenticate(&state, &headers)?;
    if request.salt.is_empty() || request.nonce.is_empty() || request.ciphertext.is_empty() {
        return Err(ApiError::bad_request(
            "salt, nonce and ciphertext must be non-empty",
        ));
    }
    if request.ciphertext.len() > MAX_CIPHERTEXT {
        return Err(ApiError::bad_request("vault payload is too large"));
    }
    if request.base_version < 0 {
        return Err(ApiError::bad_request("base_version must be >= 0"));
    }
    match state.db.put_vault(
        user_id,
        &request.salt,
        &request.nonce,
        &request.ciphertext,
        request.base_version,
    ) {
        Ok(version) => Ok(Json(json!({ "version": version }))),
        Err(err) => {
            if let Some(conflict) = err.downcast_ref::<Conflict>() {
                Err(ApiError::conflict(conflict.to_string()))
            } else {
                Err(ApiError::internal(err.to_string()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn app() -> Router {
        let db = Arc::new(ServerDb::open_in_memory().unwrap());
        router(db)
    }

    async fn request(
        app: Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        let body = match body {
            Some(value) => {
                builder = builder.header("content-type", "application/json");
                Body::from(value.to_string())
            }
            None => Body::empty(),
        };
        let response = app.oneshot(builder.body(body).unwrap()).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 5 * 1024 * 1024)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    async fn register_and_login(app: Router) -> String {
        let (status, _) = request(
            app.clone(),
            "POST",
            "/api/register",
            None,
            Some(json!({"username": "alice", "auth_password": "password-123"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, body) = request(
            app,
            "POST",
            "/api/login",
            None,
            Some(json!({"username": "alice", "auth_password": "password-123"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        body["token"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn accepts_four_mib_and_preserves_version_on_rejected_uploads() {
        let app = app();
        let token = register_and_login(app.clone()).await;
        let mib = 1024 * 1024;
        let mut version = 0;
        for (size, expected) in [
            (2 * mib, StatusCode::OK),
            (3 * mib, StatusCode::OK),
            (4 * mib, StatusCode::OK),
            (4 * mib + 1, StatusCode::BAD_REQUEST),
            (6 * mib, StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            let (status, body) = request(
                app.clone(), "PUT", "/api/vault", Some(&token),
                Some(json!({"salt":"s", "nonce":"n", "ciphertext":"x".repeat(size), "base_version": version})),
            ).await;
            assert_eq!(status, expected, "ciphertext length {size}");
            if status == StatusCode::OK {
                version += 1;
                assert_eq!(body["version"], version);
            }
        }
        let (status, body) = request(app, "GET", "/api/vault", Some(&token), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["vault"]["version"], 3);
        assert_eq!(body["vault"]["ciphertext"].as_str().unwrap().len(), 4 * mib);
    }

    #[tokio::test]
    async fn register_login_and_vault_flow() {
        let app = app();
        let token = register_and_login(app.clone()).await;

        let (status, body) = request(app.clone(), "GET", "/api/vault", Some(&token), None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["vault"].is_null());

        let (status, body) = request(
            app.clone(),
            "PUT",
            "/api/vault",
            Some(&token),
            Some(json!({"salt": "s", "nonce": "n", "ciphertext": "c", "base_version": 0})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["version"], 1);

        let (status, body) = request(app.clone(), "GET", "/api/vault", Some(&token), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["vault"]["version"], 1);
        assert_eq!(body["vault"]["ciphertext"], "c");

        let (status, _) = request(
            app,
            "PUT",
            "/api/vault",
            Some(&token),
            Some(json!({"salt": "s", "nonce": "n", "ciphertext": "stale", "base_version": 0})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn vault_requires_valid_token() {
        let app = app();
        let (status, _) = request(app.clone(), "GET", "/api/vault", None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = request(app, "GET", "/api/vault", Some("bogus"), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn duplicate_registration_and_bad_login() {
        let app = app();
        let _ = register_and_login(app.clone()).await;
        let (status, _) = request(
            app.clone(),
            "POST",
            "/api/register",
            None,
            Some(json!({"username": "alice", "auth_password": "password-123"})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _) = request(
            app,
            "POST",
            "/api/login",
            None,
            Some(json!({"username": "alice", "auth_password": "wrong-password"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn logout_revokes_token() {
        let app = app();
        let token = register_and_login(app.clone()).await;
        let (status, _) = request(app.clone(), "POST", "/api/logout", Some(&token), None).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = request(app, "GET", "/api/vault", Some(&token), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    async fn login_token(app: Router, password: &str) -> String {
        let (status, body) = request(
            app,
            "POST",
            "/api/login",
            None,
            Some(json!({"username": "alice", "auth_password": password})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        body["token"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn change_password_validates_input_and_revokes_all_sessions() {
        let app = app();
        let token = register_and_login(app.clone()).await;
        let other_token = login_token(app.clone(), "password-123").await;

        let (status, _) = request(
            app.clone(),
            "POST",
            "/api/change-password",
            None,
            Some(json!({
                "current_auth_password": "password-123",
                "new_auth_password": "new-password-456"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _) = request(
            app.clone(),
            "POST",
            "/api/change-password",
            Some(&token),
            Some(json!({
                "current_auth_password": "wrong-password",
                "new_auth_password": "new-password-456"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _) = request(
            app.clone(),
            "POST",
            "/api/change-password",
            Some(&token),
            Some(json!({
                "current_auth_password": "password-123",
                "new_auth_password": "short"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = request(
            app.clone(),
            "POST",
            "/api/change-password",
            Some(&token),
            Some(json!({
                "current_auth_password": "password-123",
                "new_auth_password": "password-123"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = request(
            app.clone(),
            "POST",
            "/api/change-password",
            Some(&token),
            Some(json!({ "current_auth_password": "password-123" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Failed attempts did not revoke existing sessions.
        let (status, _) = request(app.clone(), "GET", "/api/vault", Some(&token), None).await;
        assert_eq!(status, StatusCode::OK);

        let (status, body) = request(
            app.clone(),
            "POST",
            "/api/change-password",
            Some(&token),
            Some(json!({
                "current_auth_password": "password-123",
                "new_auth_password": "new-password-456"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "ok");

        let (status, _) = request(app.clone(), "GET", "/api/vault", Some(&token), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = request(app.clone(), "GET", "/api/vault", Some(&other_token), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _) = request(
            app.clone(),
            "POST",
            "/api/login",
            None,
            Some(json!({"username": "alice", "auth_password": "password-123"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let new_token = login_token(app.clone(), "new-password-456").await;
        let (status, _) = request(app, "GET", "/api/vault", Some(&new_token), None).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn delete_account_requires_password_and_revokes_token() {
        let app = app();
        let token = register_and_login(app.clone()).await;
        let (status, _) = request(
            app.clone(),
            "PUT",
            "/api/vault",
            Some(&token),
            Some(json!({"salt": "s", "nonce": "n", "ciphertext": "c", "base_version": 0})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _) = request(
            app.clone(),
            "DELETE",
            "/api/account",
            None,
            Some(json!({"auth_password": "password-123"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _) = request(
            app.clone(),
            "DELETE",
            "/api/account",
            Some(&token),
            Some(json!({"auth_password": "wrong-password"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _) = request(app.clone(), "DELETE", "/api/account", Some(&token), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Failed attempts leave the account intact.
        let (status, _) = request(app.clone(), "GET", "/api/vault", Some(&token), None).await;
        assert_eq!(status, StatusCode::OK);

        let (status, body) = request(
            app.clone(),
            "DELETE",
            "/api/account",
            Some(&token),
            Some(json!({"auth_password": "password-123"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "deleted");

        let (status, _) = request(app.clone(), "GET", "/api/vault", Some(&token), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = request(
            app.clone(),
            "POST",
            "/api/login",
            None,
            Some(json!({"username": "alice", "auth_password": "password-123"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
