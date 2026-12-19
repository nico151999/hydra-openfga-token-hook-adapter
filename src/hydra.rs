use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Request body sent by Ory Hydra to `oauth2.token_hook`.
#[derive(Debug, Clone, Deserialize)]
pub struct TokenHookRequest {
    pub session: Session,
    pub request: RequestContext,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Session {
    #[serde(default)]
    pub id_token: IdTokenSession,
    /// Extra claims stored for the access and refresh token.
    #[serde(default)]
    pub extra: Option<Map<String, Value>>,
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct IdTokenSession {
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub id_token_claims: Option<IdTokenClaims>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct IdTokenClaims {
    /// Existing extra claims for the ID token (`session.id_token.id_token_claims.ext`).
    #[serde(default)]
    pub ext: Option<Map<String, Value>>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RequestContext {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub requested_scopes: Vec<String>,
    #[serde(default)]
    pub granted_scopes: Vec<String>,
    #[serde(default)]
    pub granted_audience: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub payload: Map<String, Value>,
}

/// Response body sent to Hydra on HTTP 200.
#[derive(Debug, Serialize)]
pub struct TokenHookResponse {
    pub session: ResponseSession,
}

#[derive(Debug, Serialize)]
pub struct ResponseSession {
    pub id_token: Map<String, Value>,
    pub access_token: Map<String, Value>,
}

impl TokenHookRequest {
    pub fn subject(&self) -> &str {
        &self.session.id_token.subject
    }

    /// Existing claim maps. Hydra replaces both maps when the hook returns 200,
    /// so callers must start from these and only modify configured keys.
    pub fn original_claims(&self) -> (Map<String, Value>, Map<String, Value>) {
        let id_token = self
            .session
            .id_token
            .id_token_claims
            .as_ref()
            .and_then(|claims| claims.ext.clone())
            .unwrap_or_default();

        let access_token = self.session.extra.clone().unwrap_or_default();

        (id_token, access_token)
    }
}
