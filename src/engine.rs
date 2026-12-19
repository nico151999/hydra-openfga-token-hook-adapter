use std::collections::{BTreeMap, BTreeSet};

use minijinja::{Environment, UndefinedBehavior};
use serde_json::{Map, Value};

use crate::claims::{ClaimOutcome, QueryResult, collect_query_names, evaluate_claim};
use crate::config::{ClaimValue, Config, ConfigError, QueryConfig, RuleConfig};
use crate::hydra::TokenHookRequest;
use crate::openfga::{OpenFgaClient, OpenFgaError};

#[derive(Debug, thiserror::Error)]
pub enum HookError {
    #[error("template rendering failed: {0}")]
    Template(String),
    #[error("claim evaluation failed: {0}")]
    Claim(String),
    #[error("OpenFGA request failed: {0}")]
    OpenFga(#[from] OpenFgaError),
}

impl HookError {
    pub fn is_upstream(&self) -> bool {
        matches!(self, Self::OpenFga(_))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum HookDecision {
    Unchanged,
    Updated {
        id_token: Map<String, Value>,
        access_token: Map<String, Value>,
    },
}

pub struct Evaluator {
    env: Environment<'static>,
    openfga: OpenFgaClient,
}

impl std::fmt::Debug for Evaluator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Evaluator").finish_non_exhaustive()
    }
}

impl Evaluator {
    pub fn new(config: &Config) -> Result<Self, ConfigError> {
        let mut env = Environment::new();
        env.set_undefined_behavior(UndefinedBehavior::Strict);
        env.set_debug(false);

        let openfga = OpenFgaClient::new(&config.openfga).map_err(ConfigError::Runtime)?;

        Ok(Self { env, openfga })
    }

    pub fn check_ready(&self) -> Result<(), String> {
        self.openfga.check_ready()
    }

    pub async fn evaluate(
        &self,
        rules: &[RuleConfig],
        request: &TokenHookRequest,
    ) -> Result<HookDecision, HookError> {
        let (mut id_token, mut access_token) = request.original_claims();
        let original_id_token = id_token.clone();
        let original_access_token = access_token.clone();

        let context = build_context(request, &original_id_token, &original_access_token);

        for rule in rules {
            if !rule_matches(&rule.r#match, request) {
                continue;
            }

            let query_results = self.evaluate_rule_queries(rule, &context).await?;

            for (key, value) in &rule.claims.id_token {
                apply_claim(&mut id_token, key, value, &query_results)?;
            }

            for (key, value) in &rule.claims.access_token {
                apply_claim(&mut access_token, key, value, &query_results)?;
            }
        }

        if id_token == original_id_token && access_token == original_access_token {
            return Ok(HookDecision::Unchanged);
        }

        Ok(HookDecision::Updated {
            id_token,
            access_token,
        })
    }

    async fn evaluate_rule_queries(
        &self,
        rule: &RuleConfig,
        context: &Value,
    ) -> Result<BTreeMap<String, QueryResult>, HookError> {
        let mut names = BTreeSet::new();

        for value in rule
            .claims
            .id_token
            .values()
            .chain(rule.claims.access_token.values())
        {
            collect_query_names(value, &mut names);
        }

        let mut results = BTreeMap::new();

        for name in names {
            let Some(query) = rule.queries.get(&name) else {
                return Err(HookError::Claim(format!(
                    "rule '{}': query '{}' is not defined",
                    rule.name, name
                )));
            };

            let result = self.execute_query(query, context).await?;

            results.insert(name, result);
        }

        Ok(results)
    }

    async fn execute_query(
        &self,
        query: &QueryConfig,
        context: &Value,
    ) -> Result<QueryResult, HookError> {
        match query {
            QueryConfig::Check {
                user,
                relation,
                object,
            } => {
                let user = self.render(user, context)?;
                let relation = self.render(relation, context)?;
                let object = self.render(object, context)?;

                let allowed = self.openfga.check(&user, &relation, &object).await?;

                Ok(QueryResult::Bool(allowed))
            }
            QueryConfig::ListObjects {
                user,
                relation,
                object_type,
            } => {
                let user = self.render(user, context)?;
                let relation = self.render(relation, context)?;
                let object_type = self.render(object_type, context)?;

                let objects = self
                    .openfga
                    .list_objects(&user, &relation, &object_type)
                    .await?;

                Ok(QueryResult::List(objects))
            }
        }
    }

    fn render(&self, template: &str, context: &Value) -> Result<String, HookError> {
        self.env
            .render_str(template, context)
            .map_err(|err| HookError::Template(err.to_string()))
    }
}

fn apply_claim(
    claims: &mut Map<String, Value>,
    key: &str,
    value: &ClaimValue,
    results: &BTreeMap<String, QueryResult>,
) -> Result<(), HookError> {
    match evaluate_claim(value, results).map_err(|err| HookError::Claim(err.to_string()))? {
        ClaimOutcome::Set(value) => {
            claims.insert(key.to_string(), value);
        }
        ClaimOutcome::Remove => {
            claims.remove(key);
        }
    }

    Ok(())
}

fn build_context(
    request: &TokenHookRequest,
    id_token_claims: &Map<String, Value>,
    access_token_claims: &Map<String, Value>,
) -> Value {
    serde_json::json!({
        "subject": request.subject(),
        "client_id": &request.request.client_id,
        "grant_types": &request.request.grant_types,
        "scopes": &request.request.granted_scopes,
        "audiences": &request.request.granted_audience,
        "request": &request.request,
        "id_token_claims": id_token_claims,
        "access_token_claims": access_token_claims,
    })
}

fn rule_matches(mapping: &crate::config::MatchConfig, request: &TokenHookRequest) -> bool {
    if !mapping.client_ids.is_empty()
        && !mapping
            .client_ids
            .iter()
            .any(|client_id| client_id == &request.request.client_id)
    {
        return false;
    }

    if !mapping.grant_types.is_empty()
        && !request
            .request
            .grant_types
            .iter()
            .any(|grant_type| mapping.grant_types.contains(grant_type))
    {
        return false;
    }

    if mapping.require_subject && request.subject().is_empty() {
        return false;
    }

    true
}
