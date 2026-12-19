use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use hydra_openfga_token_hook_adapter::config::ConfigManager;
use hydra_openfga_token_hook_adapter::server::build_app;
use serde_json::{Value, json};
use tempfile::TempDir;

#[derive(Clone)]
struct MockFga {
    allowed: Arc<Mutex<bool>>,
    objects: Arc<Mutex<Vec<String>>>,
    fail: Arc<Mutex<bool>>,
    delay_ms: Arc<Mutex<u64>>,
    requests: Arc<Mutex<Vec<(String, Value)>>>,
    auth_headers: Arc<Mutex<Vec<Option<String>>>>,
}

impl Default for MockFga {
    fn default() -> Self {
        Self {
            allowed: Arc::new(Mutex::new(true)),
            objects: Arc::new(Mutex::new(Vec::new())),
            fail: Arc::new(Mutex::new(false)),
            delay_ms: Arc::new(Mutex::new(0)),
            requests: Arc::new(Mutex::new(Vec::new())),
            auth_headers: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl MockFga {
    fn set_allowed(&self, allowed: bool) {
        *self.allowed.lock().unwrap() = allowed;
    }

    fn set_objects(&self, objects: &[&str]) {
        *self.objects.lock().unwrap() = objects.iter().map(|value| (*value).to_string()).collect();
    }

    fn set_fail(&self, fail: bool) {
        *self.fail.lock().unwrap() = fail;
    }

    fn set_delay_ms(&self, delay: u64) {
        *self.delay_ms.lock().unwrap() = delay;
    }

    fn requests(&self) -> Vec<(String, Value)> {
        self.requests.lock().unwrap().clone()
    }

    fn auth_headers(&self) -> Vec<Option<String>> {
        self.auth_headers.lock().unwrap().clone()
    }

    fn record(&self, headers: &HeaderMap, path: String, body: Value) {
        self.requests.lock().unwrap().push((path, body));
        self.auth_headers.lock().unwrap().push(
            headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .map(str::to_string),
        );
    }
}

async fn mock_override(state: &MockFga) -> Option<Response> {
    let delay = *state.delay_ms.lock().unwrap();

    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }

    if *state.fail.lock().unwrap() {
        return Some((StatusCode::INTERNAL_SERVER_ERROR, "mock failure").into_response());
    }

    None
}

async fn mock_check(
    State(state): State<MockFga>,
    headers: HeaderMap,
    AxumPath(store): AxumPath<String>,
    Json(body): Json<Value>,
) -> Response {
    state.record(&headers, format!("check:{store}"), body);

    if let Some(response) = mock_override(&state).await {
        return response;
    }

    let allowed = *state.allowed.lock().unwrap();

    Json(json!({"allowed": allowed})).into_response()
}

async fn mock_list_objects(
    State(state): State<MockFga>,
    headers: HeaderMap,
    AxumPath(store): AxumPath<String>,
    Json(body): Json<Value>,
) -> Response {
    state.record(&headers, format!("list-objects:{store}"), body);

    if let Some(response) = mock_override(&state).await {
        return response;
    }

    let objects = state.objects.lock().unwrap().clone();

    Json(json!({"objects": objects})).into_response()
}

fn mock_router(state: MockFga) -> Router {
    Router::new()
        .route("/stores/{store}/check", post(mock_check))
        .route("/stores/{store}/list-objects", post(mock_list_objects))
        .with_state(state)
}

#[derive(Default)]
struct ConfigOptions {
    server_extra: String,
    server_body_limit: Option<usize>,
    openfga_timeout: Option<String>,
    openfga_extra: String,
}

fn config_yaml(dir: &Path, fga_url: &str, options: &ConfigOptions, rules: &str) -> String {
    let body_limit = options.server_body_limit.unwrap_or(1_048_576);
    let openfga_timeout = options
        .openfga_timeout
        .clone()
        .unwrap_or_else(|| "1s".to_string());

    format!(
        r#"server:
  bind: "127.0.0.1:0"
  path: "/token-hook"
  request_timeout: 2s
  body_limit_bytes: {body_limit}
{server_extra}

openfga:
  api_url: "{fga_url}"
  store_id_file: "{store_dir}/store_id"
  authorization_model_id_file: "{store_dir}/model_id"
  timeout: {openfga_timeout}
{openfga_extra}

rules:
{rules}
"#,
        server_extra = options.server_extra,
        store_dir = dir.join("openfga").display(),
        openfga_extra = options.openfga_extra,
        rules = rules,
    )
}

const SPARKY_RULES: &str = r#"  - name: platform-admin-groups
    match:
      client_ids: ["sparkyfitness"]
      grant_types: ["authorization_code", "refresh_token"]
      require_subject: true

    queries:
      platform_admin:
        type: check
        user: "user:{{ subject }}"
        relation: "admin"
        object: "platform:home"

    claims:
      id_token:
        groups:
          kind: if
          query: platform_admin
          then: ["platform-admins"]
          else: []
"#;

struct TestApp {
    dir: TempDir,
    mock: MockFga,
    base_url: String,
    client: reqwest::Client,
    adapters: Vec<tokio::task::JoinHandle<()>>,
    mocks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for TestApp {
    fn drop(&mut self) {
        for handle in self.adapters.drain(..) {
            handle.abort();
        }

        for handle in self.mocks.drain(..) {
            handle.abort();
        }
    }
}

impl TestApp {
    fn write_config(&self, config: &str) {
        std::fs::write(self.dir.path().join("config.yaml"), config).unwrap();
    }

    async fn post_raw(
        &self,
        path: &str,
        body: &str,
        headers: &[(&str, &str)],
    ) -> reqwest::Response {
        let mut request = self
            .client
            .post(format!("{}{path}", self.base_url))
            .header("content-type", "application/json")
            .body(body.to_string());

        for (name, value) in headers {
            request = request.header(*name, *value);
        }

        request.send().await.unwrap()
    }

    async fn post(&self, body: &Value) -> reqwest::Response {
        self.post_raw("/token-hook", &body.to_string(), &[]).await
    }

    async fn get(&self, path: &str) -> reqwest::Response {
        self.client
            .get(format!("{}{path}", self.base_url))
            .send()
            .await
            .unwrap()
    }
}

async fn start_adapter_task(dir: &Path) -> (String, tokio::task::JoinHandle<()>) {
    let manager = Arc::new(ConfigManager::load(dir.join("config.yaml")).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let app = build_app(manager);
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://{addr}"), handle)
}

async fn setup_with(options: ConfigOptions, rules: &str) -> TestApp {
    let dir = tempfile::tempdir().unwrap();
    let openfga_dir = dir.path().join("openfga");
    std::fs::create_dir_all(&openfga_dir).unwrap();
    std::fs::write(openfga_dir.join("store_id"), "store-1\n").unwrap();
    std::fs::write(openfga_dir.join("model_id"), "model-1\n").unwrap();
    std::fs::write(dir.path().join("auth-token"), "secret-token\n").unwrap();

    let mock = MockFga::default();
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_for_server = mock.clone();
    let mock_handle = tokio::spawn(async move {
        axum::serve(mock_listener, mock_router(mock_for_server))
            .await
            .unwrap();
    });

    let fga_url = format!("http://{mock_addr}");
    let config = config_yaml(dir.path(), &fga_url, &options, rules);
    std::fs::write(dir.path().join("config.yaml"), &config).unwrap();

    let (base_url, adapter_handle) = start_adapter_task(dir.path()).await;

    TestApp {
        dir,
        mock,
        base_url,
        client: reqwest::Client::new(),
        adapters: vec![adapter_handle],
        mocks: vec![mock_handle],
    }
}

async fn setup() -> TestApp {
    setup_with(ConfigOptions::default(), SPARKY_RULES).await
}

fn hook_request(client_id: &str, grant_types: &[&str]) -> Value {
    json!({
        "session": {
            "id_token": {
                "subject": "11111111-1111-1111-1111-111111111111",
                "id_token_claims": {
                    "ext": {
                        "email": "admin@example.com",
                        "email_verified": true
                    }
                }
            },
            "extra": {
                "session_id": "abc"
            },
            "client_id": client_id
        },
        "request": {
            "client_id": client_id,
            "requested_scopes": ["openid", "email", "profile", "offline_access"],
            "granted_scopes": ["openid", "email", "profile", "offline_access"],
            "granted_audience": [],
            "grant_types": grant_types,
            "payload": {
                "grant_type": [grant_types[0]]
            }
        }
    })
}

#[tokio::test]
async fn grants_groups_to_platform_admin_and_preserves_claims() {
    let app = setup().await;

    let response = app
        .post(&hook_request("sparkyfitness", &["authorization_code"]))
        .await;

    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = response.json().await.unwrap();
    assert_eq!(
        body["session"]["id_token"],
        json!({
            "email": "admin@example.com",
            "email_verified": true,
            "groups": ["platform-admins"]
        })
    );
    assert_eq!(
        body["session"]["access_token"],
        json!({"session_id": "abc"})
    );

    let requests = app.mock.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].0, "check:store-1");
    assert_eq!(
        requests[0].1,
        json!({
            "tuple_key": {
                "user": "user:11111111-1111-1111-1111-111111111111",
                "relation": "admin",
                "object": "platform:home"
            },
            "authorization_model_id": "model-1"
        })
    );
}

#[tokio::test]
async fn emits_empty_groups_for_non_admin() {
    let app = setup().await;
    app.mock.set_allowed(false);

    let response = app
        .post(&hook_request("sparkyfitness", &["refresh_token"]))
        .await;

    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = response.json().await.unwrap();
    assert_eq!(
        body["session"]["id_token"],
        json!({
            "email": "admin@example.com",
            "email_verified": true,
            "groups": []
        })
    );
    assert_eq!(
        body["session"]["access_token"],
        json!({"session_id": "abc"})
    );
}

#[tokio::test]
async fn leaves_unmatched_clients_and_grants_untouched() {
    let app = setup().await;

    let response = app
        .post(&hook_request("other-client", &["authorization_code"]))
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let response = app
        .post(&hook_request("sparkyfitness", &["client_credentials"]))
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    assert!(app.mock.requests().is_empty());
}

#[tokio::test]
async fn leaves_requests_without_subject_untouched() {
    let app = setup().await;
    let mut request = hook_request("sparkyfitness", &["authorization_code"]);
    request["session"]["id_token"]["subject"] = json!("");

    let response = app.post(&request).await;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(app.mock.requests().is_empty());
}

#[tokio::test]
async fn returns_no_content_when_claims_do_not_change() {
    let app = setup().await;
    let mut request = hook_request("sparkyfitness", &["authorization_code"]);
    request["session"]["id_token"]["id_token_claims"]["ext"]["groups"] = json!(["platform-admins"]);

    let response = app.post(&request).await;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(!app.mock.requests().is_empty());
}

#[tokio::test]
async fn rejects_invalid_json() {
    let app = setup().await;

    let response = app.post_raw("/token-hook", "{not json", &[]).await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn rejects_oversized_bodies() {
    let options = ConfigOptions {
        server_body_limit: Some(64),
        ..ConfigOptions::default()
    };
    let app = setup_with(options, SPARKY_RULES).await;

    let response = app
        .post(&hook_request("sparkyfitness", &["authorization_code"]))
        .await;

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn rejects_other_methods() {
    let app = setup().await;

    let response = app.get("/token-hook").await;

    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn enforces_shared_secret_auth() {
    let app = setup_auth().await;

    let response = app
        .post(&hook_request("sparkyfitness", &["authorization_code"]))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let body = hook_request("sparkyfitness", &["authorization_code"]).to_string();
    let response = app
        .post_raw("/token-hook", &body, &[("authorization", "Bearer wrong")])
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = app
        .post_raw(
            "/token-hook",
            &body,
            &[("authorization", "Bearer secret-token")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
}

async fn setup_auth() -> TestApp {
    let dir = tempfile::tempdir().unwrap();
    let openfga_dir = dir.path().join("openfga");
    std::fs::create_dir_all(&openfga_dir).unwrap();
    std::fs::write(openfga_dir.join("store_id"), "store-1\n").unwrap();
    std::fs::write(openfga_dir.join("model_id"), "model-1\n").unwrap();
    std::fs::write(dir.path().join("auth-token"), "secret-token\n").unwrap();

    let mock = MockFga::default();
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_for_server = mock.clone();
    let mock_handle = tokio::spawn(async move {
        axum::serve(mock_listener, mock_router(mock_for_server))
            .await
            .unwrap();
    });

    let options = ConfigOptions {
        server_extra: format!(
            "  auth:\n    header: \"Authorization\"\n    scheme: \"Bearer\"\n    token_file: \"{}\"\n",
            dir.path().join("auth-token").display()
        ),
        ..ConfigOptions::default()
    };
    let config = config_yaml(
        dir.path(),
        &format!("http://{mock_addr}"),
        &options,
        SPARKY_RULES,
    );
    std::fs::write(dir.path().join("config.yaml"), &config).unwrap();
    let (base_url, adapter_handle) = start_adapter_task(dir.path()).await;

    TestApp {
        dir,
        mock,
        base_url,
        client: reqwest::Client::new(),
        adapters: vec![adapter_handle],
        mocks: vec![mock_handle],
    }
}

#[tokio::test]
async fn fails_closed_when_openfga_fails() {
    let app = setup().await;
    app.mock.set_fail(true);

    let response = app
        .post(&hook_request("sparkyfitness", &["authorization_code"]))
        .await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn fails_closed_when_openfga_times_out() {
    let options = ConfigOptions {
        openfga_timeout: Some("50ms".to_string()),
        ..ConfigOptions::default()
    };
    let app = setup_with(options, SPARKY_RULES).await;
    app.mock.set_delay_ms(200);

    let response = app
        .post(&hook_request("sparkyfitness", &["authorization_code"]))
        .await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn passes_optional_openfga_api_token() {
    let dir = tempfile::tempdir().unwrap();
    let openfga_dir = dir.path().join("openfga");
    std::fs::create_dir_all(&openfga_dir).unwrap();
    std::fs::write(openfga_dir.join("store_id"), "store-1\n").unwrap();
    std::fs::write(openfga_dir.join("model_id"), "model-1\n").unwrap();
    std::fs::write(dir.path().join("auth-token"), "secret-token\n").unwrap();
    std::fs::write(dir.path().join("fga-token"), "fga-secret\n").unwrap();

    let mock = MockFga::default();
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_for_server = mock.clone();
    let mock_handle = tokio::spawn(async move {
        axum::serve(mock_listener, mock_router(mock_for_server))
            .await
            .unwrap();
    });

    let config = config_yaml(
        dir.path(),
        &format!("http://{mock_addr}"),
        &ConfigOptions {
            openfga_extra: format!(
                "  api_token_file: \"{}\"\n",
                dir.path().join("fga-token").display()
            ),
            ..ConfigOptions::default()
        },
        SPARKY_RULES,
    );
    std::fs::write(dir.path().join("config.yaml"), &config).unwrap();
    let (base_url, adapter_handle) = start_adapter_task(dir.path()).await;

    let app = TestApp {
        dir,
        mock,
        base_url,
        client: reqwest::Client::new(),
        adapters: vec![adapter_handle],
        mocks: vec![mock_handle],
    };

    let response = app
        .post(&hook_request("sparkyfitness", &["authorization_code"]))
        .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        app.mock.auth_headers(),
        vec![Some("Bearer fga-secret".to_string())]
    );
}

#[tokio::test]
async fn supports_list_objects_strip_type_and_remove() {
    let rules = r#"  - name: documents
    match:
      client_ids: ["docs-client"]
      require_subject: true

    queries:
      accessible_docs:
        type: list_objects
        user: "user:{{ subject }}"
        relation: "can_view"
        object_type: "document"

    claims:
      id_token:
        projects:
          kind: query
          name: accessible_docs
          transform: strip_type
        legacy:
          kind: remove
"#;
    let app = setup_with(ConfigOptions::default(), rules).await;
    app.mock
        .set_objects(&["document:roadmap", "document:planning"]);

    let mut request = hook_request("docs-client", &["authorization_code"]);
    request["session"]["id_token"]["id_token_claims"]["ext"]["legacy"] = json!("old");
    request["session"]["id_token"]["id_token_claims"]["ext"]["keep"] = json!(1);

    let response = app.post(&request).await;

    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = response.json().await.unwrap();
    assert_eq!(
        body["session"]["id_token"],
        json!({
            "email": "admin@example.com",
            "email_verified": true,
            "projects": ["roadmap", "planning"],
            "keep": 1
        })
    );
    assert_eq!(
        body["session"]["access_token"],
        json!({"session_id": "abc"})
    );

    let requests = app.mock.requests();
    assert_eq!(requests[0].0, "list-objects:store-1");
    assert_eq!(
        requests[0].1,
        json!({
            "user": "user:11111111-1111-1111-1111-111111111111",
            "relation": "can_view",
            "type": "document",
            "authorization_model_id": "model-1"
        })
    );
}

#[tokio::test]
async fn merges_access_token_claims_and_literal_claims() {
    let rules = r#"  - name: extra
    match:
      client_ids: ["client"]
    queries:
      admin:
        type: check
        user: "user:{{ subject }}"
        relation: "admin"
        object: "platform:home"
    claims:
      access_token:
        role:
          kind: if
          query: admin
          then: "admin"
          else: "member"
        tenant: "home"
"#;
    let app = setup_with(ConfigOptions::default(), rules).await;
    let mut request = hook_request("client", &["authorization_code"]);
    request["session"]["extra"]["existing"] = json!(true);

    let response = app.post(&request).await;

    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = response.json().await.unwrap();
    assert_eq!(
        body["session"]["access_token"],
        json!({"session_id": "abc", "existing": true, "role": "admin", "tenant": "home"})
    );
    assert_eq!(
        body["session"]["id_token"],
        json!({"email": "admin@example.com", "email_verified": true})
    );
}

#[tokio::test]
async fn readiness_requires_readable_state_files() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.yaml");
    let config = config_yaml(
        dir.path(),
        "http://127.0.0.1:1",
        &ConfigOptions::default(),
        SPARKY_RULES,
    );
    std::fs::write(&config_path, &config).unwrap();

    let (base_url, handle) = start_adapter_task(dir.path()).await;
    let client = reqwest::Client::new();

    let response = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    std::fs::create_dir_all(dir.path().join("openfga")).unwrap();
    std::fs::write(dir.path().join("openfga/store_id"), "store-1\n").unwrap();
    std::fs::write(dir.path().join("openfga/model_id"), "model-1\n").unwrap();

    let response = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = client
        .get(format!("{base_url}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    handle.abort();
}

#[tokio::test]
async fn reloads_config_when_file_changes_and_keeps_last_valid() {
    let app = setup().await;

    // First request uses the initial rule (groups from OpenFGA).
    let response = app
        .post(&hook_request("sparkyfitness", &["authorization_code"]))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    assert_eq!(
        body["session"]["id_token"]["groups"],
        json!(["platform-admins"])
    );

    // Determine the mock OpenFGA URL by reading the current config.
    let current = std::fs::read_to_string(app.dir.path().join("config.yaml")).unwrap();
    let fga_url = current
        .lines()
        .find_map(|line| line.trim().strip_prefix("api_url: "))
        .unwrap()
        .trim_matches('"')
        .to_string();

    // Wait a moment so the filesystem signature can change.
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Write a new valid config with a different static claim value.
    let updated_rules = r#"  - name: platform-admin-groups
    match:
      client_ids: ["sparkyfitness"]
    queries:
      platform_admin:
        type: check
        user: "user:{{ subject }}"
        relation: "admin"
        object: "platform:home"
    claims:
      id_token:
        groups:
          kind: if
          query: platform_admin
          then: ["admins-v2"]
          else: []
"#;
    app.write_config(&config_yaml(
        app.dir.path(),
        &fga_url,
        &ConfigOptions::default(),
        updated_rules,
    ));

    let response = app
        .post(&hook_request("sparkyfitness", &["authorization_code"]))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["session"]["id_token"]["groups"], json!(["admins-v2"]));

    // Write an invalid config; the last valid runtime must stay active.
    tokio::time::sleep(Duration::from_millis(20)).await;
    app.write_config("openfga: [invalid");

    let response = app
        .post(&hook_request("sparkyfitness", &["authorization_code"]))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["session"]["id_token"]["groups"], json!(["admins-v2"]));
}

#[tokio::test]
async fn server_timeout_fails_closed() {
    let options = ConfigOptions {
        openfga_timeout: Some("5s".to_string()),
        ..ConfigOptions::default()
    };
    let app = setup_with(options, SPARKY_RULES).await;
    app.mock.set_delay_ms(2500);

    let response = app
        .post(&hook_request("sparkyfitness", &["authorization_code"]))
        .await;

    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
}
