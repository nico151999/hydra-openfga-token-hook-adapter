use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use serde_json::json;

use crate::config::OpenFgaConfig;

#[derive(Debug, thiserror::Error)]
pub enum OpenFgaError {
    #[error("failed to read OpenFGA config file '{path}': {message}")]
    ConfigFile { path: String, message: String },
    #[error("OpenFGA config file '{path}' is empty")]
    EmptyConfigFile { path: String },
    #[error("failed to call OpenFGA: {0}")]
    Request(String),
    #[error("OpenFGA returned HTTP {status}: {message}")]
    UnexpectedStatus { status: u16, message: String },
    #[error("failed to decode OpenFGA response: {0}")]
    Response(String),
}

#[derive(Debug, Clone)]
pub struct OpenFgaClient {
    http: reqwest::Client,
    api_url: String,
    store_id_file: PathBuf,
    model_id_file: Option<PathBuf>,
    api_token_file: Option<PathBuf>,
    timeout: Duration,
}

impl OpenFgaClient {
    pub fn new(config: &OpenFgaConfig) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .build()
            .map_err(|err| format!("failed to create HTTP client: {err}"))?;

        Ok(Self {
            http,
            api_url: config.api_url.trim_end_matches('/').to_string(),
            store_id_file: config.store_id_file.clone(),
            model_id_file: config.authorization_model_id_file.clone(),
            api_token_file: config.api_token_file.clone(),
            timeout: config.timeout,
        })
    }

    pub fn store_id(&self) -> Result<String, OpenFgaError> {
        read_state_file(&self.store_id_file, "store_id")
    }

    pub fn model_id(&self) -> Result<Option<String>, OpenFgaError> {
        let Some(path) = &self.model_id_file else {
            return Ok(None);
        };

        match read_optional_state_file(path) {
            Ok(Some(value)) => Ok(Some(value)),
            Ok(None) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Checks that required OpenFGA state files are readable without emitting
    /// the stored values in errors.
    pub fn check_ready(&self) -> Result<(), String> {
        self.store_id().map_err(|err| err.to_string())?;
        self.model_id().map_err(|err| err.to_string())?;

        if let Some(path) = &self.api_token_file {
            read_config_file(path, "api_token").map_err(|err| err.to_string())?;
        }

        Ok(())
    }

    pub async fn check(
        &self,
        user: &str,
        relation: &str,
        object: &str,
    ) -> Result<bool, OpenFgaError> {
        let store_id = self.store_id()?;
        let model_id = self.model_id()?;

        let mut body = json!({
            "tuple_key": {
                "user": user,
                "relation": relation,
                "object": object,
            }
        });

        if let Some(model_id) = model_id {
            body["authorization_model_id"] = json!(model_id);
        }

        #[derive(Deserialize)]
        struct CheckResponse {
            allowed: bool,
        }

        let response: CheckResponse = self
            .post(&format!("/stores/{store_id}/check"), &body)
            .await?;

        Ok(response.allowed)
    }

    pub async fn list_objects(
        &self,
        user: &str,
        relation: &str,
        object_type: &str,
    ) -> Result<Vec<String>, OpenFgaError> {
        let store_id = self.store_id()?;
        let model_id = self.model_id()?;

        let mut body = json!({
            "user": user,
            "relation": relation,
            "type": object_type,
        });

        if let Some(model_id) = model_id {
            body["authorization_model_id"] = json!(model_id);
        }

        #[derive(Deserialize)]
        struct ListObjectsResponse {
            #[serde(default)]
            objects: Vec<String>,
        }

        let response: ListObjectsResponse = self
            .post(&format!("/stores/{store_id}/list-objects"), &body)
            .await?;

        Ok(response.objects)
    }

    async fn post<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<T, OpenFgaError> {
        let url = format!("{}{}", self.api_url, path);
        let mut request = self.http.post(url).timeout(self.timeout).json(body);

        if let Some(token_path) = &self.api_token_file {
            let token = read_config_file(token_path, "api_token")?;
            request = request.bearer_auth(token);
        }

        let response = request
            .send()
            .await
            .map_err(|err| OpenFgaError::Request(err.to_string()))?;
        let status = response.status();

        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            let message: String = body.chars().take(512).collect();

            return Err(OpenFgaError::UnexpectedStatus {
                status: status.as_u16(),
                message,
            });
        }

        response
            .json::<T>()
            .await
            .map_err(|err| OpenFgaError::Response(err.to_string()))
    }
}

fn read_state_file(path: &PathBuf, name: &str) -> Result<String, OpenFgaError> {
    match read_optional_state_file(path)? {
        Some(value) => Ok(value),
        None => Err(OpenFgaError::EmptyConfigFile {
            path: format!("{name} ({})", path.display()),
        }),
    }
}

fn read_optional_state_file(path: &PathBuf) -> Result<Option<String>, OpenFgaError> {
    let content = std::fs::read_to_string(path).map_err(|err| OpenFgaError::ConfigFile {
        path: path.display().to_string(),
        message: err.to_string(),
    })?;
    let trimmed = content.trim();

    if trimmed.is_empty() {
        return Ok(None);
    }

    Ok(Some(trimmed.to_string()))
}

fn read_config_file(path: &PathBuf, name: &str) -> Result<String, OpenFgaError> {
    let content = std::fs::read_to_string(path).map_err(|err| OpenFgaError::ConfigFile {
        path: format!("{name} ({})", path.display()),
        message: err.to_string(),
    })?;
    let trimmed = content.trim();

    if trimmed.is_empty() {
        return Err(OpenFgaError::EmptyConfigFile {
            path: format!("{name} ({})", path.display()),
        });
    }

    Ok(trimmed.to_string())
}
