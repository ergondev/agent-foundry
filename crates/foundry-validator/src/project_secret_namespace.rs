//! Strict Draft 2020-12 parity validator for `project-secret-namespace-v1`
//! (`agent-foundry.project-secret-namespace.v1`).
//!
//! Security invariant: error messages report only field paths and violated rules.
//! They NEVER echo raw field values, unknown property names, or invalid enum values
//! that might accidentally contain a secret.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::app_identity::{
    check_keys, is_valid_canonical_repository_slug, is_valid_identifier, is_valid_secret_namespace,
    is_valid_shared_org_ref, looks_like_plaintext_secret,
};

pub const PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION: &str =
    "agent-foundry.project-secret-namespace.v1";
pub const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;

const MAX_VALIDATION_ERRORS: usize = 32;
const OMITTED_ERRORS_NOTE: &str = "additional validation errors omitted";

const TOP_REQUIRED: &[&str] = &[
    "schemaVersion",
    "namespace",
    "repository",
    "accessPolicy",
    "allowedPrincipals",
    "grantGeneration",
    "bootstrapApprovalId",
];
const TOP_OPTIONAL: &[&str] = &["sharedReadOnlyRefs"];

const PRINCIPALS_REQUIRED: &[&str] = &[
    "orchestratorProject",
    "inheritToDelegatedWorkers",
    "maxDelegationDepth",
];

const ACCESS_POLICIES: &[&str] = &[
    "bootstrap_once_standing_project_access",
    "per_request_approval",
];

fn push_error(errors: &mut Vec<String>, msg: String) -> bool {
    if errors.len() < MAX_VALIDATION_ERRORS {
        errors.push(msg);
        true
    } else {
        false
    }
}

fn finalize_errors(mut errors: Vec<String>, truncated: bool) -> Result<(), Vec<String>> {
    if truncated {
        errors.push(OMITTED_ERRORS_NOTE.to_string());
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn as_strict_u64(v: &Value) -> Option<u64> {
    v.as_u64()
}

/// Validates a parsed [`Value`] against `agent-foundry.project-secret-namespace.v1`
/// invariants without echoing raw field values, unknown field names, or invalid enum values.
pub fn validate_project_secret_namespace_value(value: &Value) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let mut truncated = false;

    let Some(obj) = value.as_object() else {
        return Err(vec![
            "project secret namespace must be a JSON object".to_string(),
        ]);
    };

    if check_keys(obj, TOP_REQUIRED, TOP_OPTIONAL, "", &mut errors) {
        return finalize_errors(errors, false);
    }

    if obj.get("schemaVersion").and_then(Value::as_str)
        != Some(PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION)
    {
        truncated |= !push_error(
            &mut errors,
            format!("schemaVersion must equal '{PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION}'"),
        );
    }

    let repository = obj.get("repository").and_then(Value::as_str);
    let valid_repo = repository.is_some_and(is_valid_canonical_repository_slug);
    if !valid_repo {
        truncated |= !push_error(
            &mut errors,
            "repository must match ^[a-z0-9._-]+/[a-z0-9._-]+$ without '..'".to_string(),
        );
    }

    match obj.get("namespace").and_then(Value::as_str) {
        Some(ns) if is_valid_secret_namespace(ns) => {
            if looks_like_plaintext_secret(ns) {
                truncated |= !push_error(
                    &mut errors,
                    "namespace must not contain a plaintext secret".to_string(),
                );
            }
            if let Some(repo) = repository
                && valid_repo
                && ns != format!("app:{repo}")
            {
                truncated |= !push_error(
                    &mut errors,
                    "namespace must equal 'app:<repository>'".to_string(),
                );
            }
        }
        _ => {
            truncated |= !push_error(
                &mut errors,
                "namespace must match ^app:[a-z0-9._-]+/[a-z0-9._-]+$ without '..'".to_string(),
            );
        }
    }

    if !matches!(
        obj.get("accessPolicy").and_then(Value::as_str),
        Some(p) if ACCESS_POLICIES.contains(&p)
    ) {
        truncated |= !push_error(
            &mut errors,
            "accessPolicy must be one of: bootstrap_once_standing_project_access, per_request_approval"
                .to_string(),
        );
    }

    match obj.get("allowedPrincipals").and_then(Value::as_object) {
        Some(ap) => {
            if !check_keys(
                ap,
                PRINCIPALS_REQUIRED,
                &[],
                "allowedPrincipals.",
                &mut errors,
            ) {
                match ap.get("orchestratorProject").and_then(Value::as_str) {
                    Some(proj) if is_valid_canonical_repository_slug(proj) => {
                        if looks_like_plaintext_secret(proj) {
                            truncated |= !push_error(
                                &mut errors,
                                "allowedPrincipals.orchestratorProject must not contain a plaintext secret"
                                    .to_string(),
                            );
                        }
                        if let Some(repo) = repository
                            && valid_repo
                            && proj != repo
                        {
                            truncated |= !push_error(
                                &mut errors,
                                "allowedPrincipals.orchestratorProject must equal repository"
                                    .to_string(),
                            );
                        }
                    }
                    _ => {
                        truncated |= !push_error(
                            &mut errors,
                            "allowedPrincipals.orchestratorProject must match ^[a-z0-9._-]+/[a-z0-9._-]+$ without '..'"
                                .to_string(),
                        );
                    }
                }

                let inherit = ap.get("inheritToDelegatedWorkers").and_then(Value::as_bool);
                if inherit.is_none() {
                    truncated |= !push_error(
                        &mut errors,
                        "allowedPrincipals.inheritToDelegatedWorkers must be a boolean".to_string(),
                    );
                }

                let depth = ap.get("maxDelegationDepth").and_then(as_strict_u64);
                match depth {
                    Some(d) if d <= 2 => {
                        if inherit == Some(false) && d != 0 {
                            truncated |= !push_error(
                                &mut errors,
                                "allowedPrincipals.maxDelegationDepth must be 0 when inheritToDelegatedWorkers is false"
                                    .to_string(),
                            );
                        }
                    }
                    _ => {
                        truncated |= !push_error(
                            &mut errors,
                            "allowedPrincipals.maxDelegationDepth must be an integer in 0..=2"
                                .to_string(),
                        );
                    }
                }
            }
        }
        None => {
            truncated |= !push_error(
                &mut errors,
                "allowedPrincipals must be an object".to_string(),
            );
        }
    }

    if let Some(refs_val) = obj.get("sharedReadOnlyRefs") {
        match refs_val.as_array() {
            Some(refs) if refs.len() <= 32 => {
                let mut seen = BTreeSet::new();
                for (idx, item) in refs.iter().enumerate() {
                    match item.as_str() {
                        Some(shared_ref) if is_valid_shared_org_ref(shared_ref) => {
                            if !seen.insert(shared_ref) {
                                truncated |= !push_error(
                                    &mut errors,
                                    format!(
                                        "sharedReadOnlyRefs[{idx}] duplicates an earlier entry"
                                    ),
                                );
                            }
                            if looks_like_plaintext_secret(shared_ref) {
                                truncated |= !push_error(
                                    &mut errors,
                                    format!(
                                        "sharedReadOnlyRefs[{idx}] must not contain a plaintext secret"
                                    ),
                                );
                            }
                        }
                        _ => {
                            truncated |= !push_error(
                                &mut errors,
                                format!(
                                    "sharedReadOnlyRefs[{idx}] must match ^org:[a-z0-9-]+/[a-z0-9._-]+$ without '..' or trailing '/'"
                                ),
                            );
                        }
                    }
                }
            }
            _ => {
                truncated |= !push_error(
                    &mut errors,
                    "sharedReadOnlyRefs must be an array with at most 32 items".to_string(),
                );
            }
        }
    }

    match obj.get("grantGeneration").and_then(as_strict_u64) {
        Some(g) if (1..=MAX_SAFE_INT).contains(&g) => {}
        _ => {
            truncated |= !push_error(
                &mut errors,
                format!("grantGeneration must be an integer in 1..={MAX_SAFE_INT}"),
            );
        }
    }

    match obj.get("bootstrapApprovalId").and_then(Value::as_str) {
        Some(id) if is_valid_identifier(id) => {
            if looks_like_plaintext_secret(id) {
                truncated |= !push_error(
                    &mut errors,
                    "bootstrapApprovalId must not contain a plaintext secret".to_string(),
                );
            }
        }
        _ => {
            truncated |= !push_error(
                &mut errors,
                "bootstrapApprovalId must match ^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$ and be NFC-normalized"
                    .to_string(),
            );
        }
    }

    finalize_errors(errors, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn valid_doc() -> Value {
        json!({
            "schemaVersion": PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION,
            "namespace": "app:acme/mobile-suite",
            "repository": "acme/mobile-suite",
            "accessPolicy": "bootstrap_once_standing_project_access",
            "allowedPrincipals": {
                "orchestratorProject": "acme/mobile-suite",
                "inheritToDelegatedWorkers": true,
                "maxDelegationDepth": 2
            },
            "sharedReadOnlyRefs": ["org:acme/apple-distribution"],
            "grantGeneration": 1,
            "bootstrapApprovalId": "apr_mobile_suite_bootstrap"
        })
    }

    #[test]
    fn valid_namespace_passes() {
        assert!(validate_project_secret_namespace_value(&valid_doc()).is_ok());
    }

    #[test]
    fn rejects_orchestrator_project_mismatch_and_non_slug() {
        let mut d = valid_doc();
        d["allowedPrincipals"]["orchestratorProject"] = json!("acme/other-repo");
        assert!(validate_project_secret_namespace_value(&d).is_err());

        let mut d = valid_doc();
        d["allowedPrincipals"]["orchestratorProject"] = json!("proj:acme-mobile");
        assert!(validate_project_secret_namespace_value(&d).is_err());
    }

    #[test]
    fn rejects_invalid_and_duplicate_shared_refs() {
        for bad in [
            "vault://shared/org-certs/apple-distribution",
            "org:Acme/apple-distribution",
            "org:acme/../escape",
            "org:acme/trailing/",
            "org:acme/cert?foo=bar",
            "org:acme/cert#frag",
            "org:acme/user@cert",
        ] {
            let mut d = valid_doc();
            d["sharedReadOnlyRefs"] = json!([bad]);
            let errs = validate_project_secret_namespace_value(&d).expect_err("must reject");
            for err in errs {
                assert!(!err.contains(bad), "error leaked raw ref: {err}");
            }
        }

        let mut d = valid_doc();
        d["sharedReadOnlyRefs"] =
            json!(["org:acme/apple-distribution", "org:acme/apple-distribution"]);
        assert!(validate_project_secret_namespace_value(&d).is_err());
    }

    #[test]
    fn rejects_bounds_and_nested_unknown_fields() {
        let mut d = valid_doc();
        d["allowedPrincipals"]["maxDelegationDepth"] = json!(3);
        assert!(validate_project_secret_namespace_value(&d).is_err());

        let mut d = valid_doc();
        d["allowedPrincipals"]["extra"] = json!(true);
        assert!(validate_project_secret_namespace_value(&d).is_err());

        let mut d = valid_doc();
        d["grantGeneration"] = json!(MAX_SAFE_INT + 1);
        assert!(validate_project_secret_namespace_value(&d).is_err());
    }

    #[test]
    fn rejects_uppercase_repository_and_namespace() {
        let mut d = valid_doc();
        d["repository"] = json!("Acme/Suite");
        d["namespace"] = json!("app:Acme/Suite");
        d["allowedPrincipals"]["orchestratorProject"] = json!("Acme/Suite");
        assert!(validate_project_secret_namespace_value(&d).is_err());
    }
}
