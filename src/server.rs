use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use subtle::ConstantTimeEq;
use tracing::{debug, error};

use crate::config::{AuthConfig, ConfigManager, Runtime};
use crate::engine::HookDecision;
use crate::hydra::{ResponseSession, TokenHookRequest, TokenHookResponse};
use crate::telemetry::shutdown_signal;

#[derive(Clone)]
pub struct AppState {
    manager: Arc<ConfigManager>,
}

pub fn build_app(manager: Arc<ConfigManager>) -> Router {
    let path = manager.current().config.server.path.clone();
    let state = AppState { manager };

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route(&path, post(token_hook))
        .with_state(state)
}

pub async fn run(
    manager: Arc<ConfigManager>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let runtime = manager.current();
    let addr: SocketAddr = runtime.config.server.bind.parse().map_err(|err| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid bind address: {err}"),
        )
    })?;
    let listener = tokio::net::TcpListener::bind(addr).await?;

    tracing::info!(%addr, path = %runtime.config.server.path, "listening");

    let app = build_app(manager);

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

async fn healthz() -> Response {
    (StatusCode::OK, "ok").into_response()
}

async fn readyz(State(state): State<AppState>) -> Response {
    let runtime = state.manager.current();

    match readiness(&runtime) {
        Ok(()) => (StatusCode::OK, "ok").into_response(),
        Err(reason) => {
            debug!(%reason, "readiness check failed");

            (StatusCode::SERVICE_UNAVAILABLE, "not ready").into_response()
        }
    }
}

fn readiness(runtime: &Runtime) -> Result<(), String> {
    runtime.evaluator.check_ready()?;

    if let Some(auth) = &runtime.config.server.auth {
        check_auth_token_file(auth)?;
    }

    Ok(())
}

async fn token_hook(State(state): State<AppState>, request: Request) -> Response {
    let runtime = state.manager.current();

    if let Some(auth) = &runtime.config.server.auth {
        match authorize(&request, auth) {
            Ok(true) => {}
            Ok(false) => return (StatusCode::UNAUTHORIZED, "unauthorized").into_response(),
            Err(err) => {
                error!(%err, "failed to check request authentication");

                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "authentication check failed",
                )
                    .into_response();
            }
        }
    }

    let limit = runtime.config.server.body_limit_bytes;
    let body = match to_bytes(request.into_body(), limit).await {
        Ok(body) => body,
        Err(_) => {
            return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response();
        }
    };

    let hook_request: TokenHookRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(err) => {
            debug!(%err, "rejecting invalid token hook request body");

            return (StatusCode::BAD_REQUEST, "invalid token hook request").into_response();
        }
    };

    let timeout = runtime.config.server.request_timeout;
    let evaluation = runtime
        .evaluator
        .evaluate(&runtime.config.rules, &hook_request);

    match tokio::time::timeout(timeout, evaluation).await {
        Err(_) => {
            error!("token hook evaluation timed out");

            (
                StatusCode::GATEWAY_TIMEOUT,
                "token hook evaluation timed out",
            )
                .into_response()
        }
        Ok(Err(err)) => {
            let status = if err.is_upstream() {
                StatusCode::BAD_GATEWAY
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };

            error!(%err, status = status.as_u16(), "token hook evaluation failed");

            (status, "token hook evaluation failed").into_response()
        }
        Ok(Ok(HookDecision::Unchanged)) => StatusCode::NO_CONTENT.into_response(),
        Ok(Ok(HookDecision::Updated {
            id_token,
            access_token,
        })) => Json(TokenHookResponse {
            session: ResponseSession {
                id_token,
                access_token,
            },
        })
        .into_response(),
    }
}

fn authorize(request: &Request, auth: &AuthConfig) -> Result<bool, String> {
    let expected = expected_auth_value(auth)?;

    let Some(actual) = request.headers().get(auth.header.as_str()) else {
        return Ok(false);
    };

    Ok(constant_time_eq(actual.as_bytes(), expected.as_bytes()))
}

fn check_auth_token_file(auth: &AuthConfig) -> Result<(), String> {
    expected_auth_value(auth).map(|_| ())
}

fn expected_auth_value(auth: &AuthConfig) -> Result<String, String> {
    let token = std::fs::read_to_string(&auth.token_file).map_err(|err| {
        format!(
            "failed to read auth token file {}: {err}",
            auth.token_file.display()
        )
    })?;
    let token = token.trim();

    if token.is_empty() {
        return Err(format!(
            "auth token file {} is empty",
            auth.token_file.display()
        ));
    }

    Ok(match &auth.scheme {
        Some(scheme) => format!("{scheme} {token}"),
        None => token.to_string(),
    })
}

fn constant_time_eq(actual: &[u8], expected: &[u8]) -> bool {
    if actual.len() != expected.len() {
        return false;
    }

    bool::from(actual.ct_eq(expected))
}
