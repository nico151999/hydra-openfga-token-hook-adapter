use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::config::{ClaimExpr, ClaimValue, Transform};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryResult {
    Bool(bool),
    List(Vec<String>),
}

impl QueryResult {
    fn into_value(self) -> Value {
        match self {
            Self::Bool(value) => Value::Bool(value),
            Self::List(values) => Value::Array(values.into_iter().map(Value::String).collect()),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ClaimOutcome {
    Set(Value),
    Remove,
}

#[derive(Debug, thiserror::Error)]
pub enum ClaimError {
    #[error("query '{0}' was not evaluated")]
    MissingQuery(String),
    #[error("query '{query}' returned a non-boolean result for an if expression")]
    NotBoolean { query: String },
    #[error("transform strip_type requires a list result from query '{0}'")]
    NotList(String),
    #[error("concat values must be arrays or scalars, got an object")]
    ConcatObject,
    #[error("concat values cannot contain remove expressions")]
    ConcatRemove,
}

pub fn collect_query_names(value: &ClaimValue, names: &mut BTreeSet<String>) {
    if let ClaimValue::Expr(expr) = value {
        match expr {
            ClaimExpr::Literal { .. } | ClaimExpr::Remove => {}
            ClaimExpr::Query { name, .. } => {
                names.insert(name.clone());
            }
            ClaimExpr::If {
                query,
                then,
                else_value,
            } => {
                names.insert(query.clone());
                collect_query_names(then, names);
                collect_query_names(else_value, names);
            }
            ClaimExpr::Concat { values } => {
                for value in values {
                    collect_query_names(value, names);
                }
            }
        }
    }
}

pub fn evaluate_claim(
    value: &ClaimValue,
    results: &BTreeMap<String, QueryResult>,
) -> Result<ClaimOutcome, ClaimError> {
    match value {
        ClaimValue::Literal(value) => Ok(ClaimOutcome::Set(value.clone())),
        ClaimValue::Expr(expr) => evaluate_expr(expr, results),
    }
}

fn evaluate_expr(
    expr: &ClaimExpr,
    results: &BTreeMap<String, QueryResult>,
) -> Result<ClaimOutcome, ClaimError> {
    match expr {
        ClaimExpr::Literal { value } => Ok(ClaimOutcome::Set(value.clone())),
        ClaimExpr::Remove => Ok(ClaimOutcome::Remove),
        ClaimExpr::Query { name, transform } => {
            let result = results
                .get(name)
                .cloned()
                .ok_or_else(|| ClaimError::MissingQuery(name.clone()))?;

            match transform {
                None => Ok(ClaimOutcome::Set(result.into_value())),
                Some(Transform::StripType) => match result {
                    QueryResult::List(values) => Ok(ClaimOutcome::Set(Value::Array(
                        values
                            .into_iter()
                            .map(|item| Value::String(strip_type(&item)))
                            .collect(),
                    ))),
                    QueryResult::Bool(_) => Err(ClaimError::NotList(name.clone())),
                },
            }
        }
        ClaimExpr::If {
            query,
            then,
            else_value,
        } => match results.get(query) {
            Some(QueryResult::Bool(true)) => evaluate_claim(then, results),
            Some(QueryResult::Bool(false)) => evaluate_claim(else_value, results),
            Some(QueryResult::List(_)) => Err(ClaimError::NotBoolean {
                query: query.clone(),
            }),
            None => Err(ClaimError::MissingQuery(query.clone())),
        },
        ClaimExpr::Concat { values } => {
            let mut combined = Vec::new();

            for value in values {
                match evaluate_claim(value, results)? {
                    ClaimOutcome::Remove => return Err(ClaimError::ConcatRemove),
                    ClaimOutcome::Set(Value::Array(items)) => combined.extend(items),
                    ClaimOutcome::Set(Value::Object(_)) => return Err(ClaimError::ConcatObject),
                    ClaimOutcome::Set(scalar) => combined.push(scalar),
                }
            }

            Ok(ClaimOutcome::Set(Value::Array(combined)))
        }
    }
}

fn strip_type(value: &str) -> String {
    value
        .split_once(':')
        .map(|(_, stripped)| stripped)
        .unwrap_or(value)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn results(pairs: &[(&str, QueryResult)]) -> BTreeMap<String, QueryResult> {
        pairs
            .iter()
            .map(|(name, result)| ((*name).to_string(), result.clone()))
            .collect()
    }

    #[test]
    fn evaluates_literals_and_queries() {
        let allowed = results(&[("admin", QueryResult::Bool(true))]);
        let value = ClaimValue::Literal(json!(["a", "b"]));
        assert_eq!(
            evaluate_claim(&value, &allowed).unwrap(),
            ClaimOutcome::Set(json!(["a", "b"]))
        );

        let value = ClaimValue::Expr(ClaimExpr::Query {
            name: "admin".to_string(),
            transform: None,
        });
        assert_eq!(
            evaluate_claim(&value, &allowed).unwrap(),
            ClaimOutcome::Set(json!(true))
        );
    }

    #[test]
    fn evaluates_if_expression() {
        let value = ClaimValue::Expr(ClaimExpr::If {
            query: "admin".to_string(),
            then: Box::new(ClaimValue::Literal(json!(["platform-admins"]))),
            else_value: Box::new(ClaimValue::Literal(json!([]))),
        });

        let allowed = results(&[("admin", QueryResult::Bool(true))]);
        assert_eq!(
            evaluate_claim(&value, &allowed).unwrap(),
            ClaimOutcome::Set(json!(["platform-admins"]))
        );

        let denied = results(&[("admin", QueryResult::Bool(false))]);
        assert_eq!(
            evaluate_claim(&value, &denied).unwrap(),
            ClaimOutcome::Set(json!([]))
        );
    }

    #[test]
    fn strips_type_from_list_results() {
        let value = ClaimValue::Expr(ClaimExpr::Query {
            name: "docs".to_string(),
            transform: Some(Transform::StripType),
        });
        let results = results(&[(
            "docs",
            QueryResult::List(vec!["document:roadmap".to_string(), "plain".to_string()]),
        )]);

        assert_eq!(
            evaluate_claim(&value, &results).unwrap(),
            ClaimOutcome::Set(json!(["roadmap", "plain"]))
        );
    }

    #[test]
    fn concatenates_values() {
        let value = ClaimValue::Expr(ClaimExpr::Concat {
            values: vec![
                ClaimValue::Literal(json!(["a"])),
                ClaimValue::Literal(json!("b")),
                ClaimValue::Expr(ClaimExpr::Query {
                    name: "extra".to_string(),
                    transform: None,
                }),
            ],
        });
        let results = results(&[("extra", QueryResult::List(vec!["c".to_string()]))]);

        assert_eq!(
            evaluate_claim(&value, &results).unwrap(),
            ClaimOutcome::Set(json!(["a", "b", "c"]))
        );
    }

    #[test]
    fn removes_claims() {
        let value = ClaimValue::Expr(ClaimExpr::Remove);
        assert_eq!(
            evaluate_claim(&value, &BTreeMap::new()).unwrap(),
            ClaimOutcome::Remove
        );
    }

    #[test]
    fn reports_errors() {
        let missing = ClaimValue::Expr(ClaimExpr::Query {
            name: "missing".to_string(),
            transform: None,
        });
        assert!(matches!(
            evaluate_claim(&missing, &BTreeMap::new()).unwrap_err(),
            ClaimError::MissingQuery(_)
        ));

        let not_bool = ClaimValue::Expr(ClaimExpr::If {
            query: "list".to_string(),
            then: Box::new(ClaimValue::Literal(json!(1))),
            else_value: Box::new(ClaimValue::Literal(json!(2))),
        });
        let results = results(&[("list", QueryResult::List(vec![]))]);
        assert!(matches!(
            evaluate_claim(&not_bool, &results).unwrap_err(),
            ClaimError::NotBoolean { .. }
        ));

        let concat_object = ClaimValue::Expr(ClaimExpr::Concat {
            values: vec![ClaimValue::Literal(json!({"a": 1}))],
        });
        assert!(matches!(
            evaluate_claim(&concat_object, &BTreeMap::new()).unwrap_err(),
            ClaimError::ConcatObject
        ));
    }

    #[test]
    fn collects_query_names_recursively() {
        let value = ClaimValue::Expr(ClaimExpr::If {
            query: "first".to_string(),
            then: Box::new(ClaimValue::Expr(ClaimExpr::Query {
                name: "second".to_string(),
                transform: None,
            })),
            else_value: Box::new(ClaimValue::Literal(json!([]))),
        });
        let mut names = BTreeSet::new();
        collect_query_names(&value, &mut names);

        assert_eq!(
            names.into_iter().collect::<Vec<_>>(),
            vec!["first".to_string(), "second".to_string()]
        );
    }
}
