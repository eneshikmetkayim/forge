//! Explicit-deny-wins Attribute-Based Access Control (ABAC) policy engine.
//!
//! [`AbacEngine`] evaluates structured [`AuthzRequest`] contexts against an
//! ordered set of [`AbacPolicy`] rules composed from declarative [`Condition`]
//! trees:
//!
//! - **Default-Deny:** When no [`PolicyEffect::Allow`] rule matches, access is
//!   denied (`allowed: false`).
//! - **Explicit-Deny-Wins:** If **any** [`PolicyEffect::Deny`] rule matches,
//!   access is unconditionally denied regardless of rule ordering or how many
//!   `Allow` rules also matched.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::policy::AuthRejection;

/// Authorization evaluation context carrying subject, action, resource, and
/// environment attributes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthzRequest {
    /// Authenticated subject identifier (e.g. `"user-42"`).
    pub subject_id: String,
    /// Roles granted to the subject.
    pub roles: Vec<String>,
    /// Arbitrary subject attributes (e.g. `"tenant_id"`, `"department"`, `"clearance"`).
    pub subject_attrs: BTreeMap<String, String>,
    /// Requested action (e.g. `"documents:read"`, `"delete"`).
    pub action: String,
    /// Target resource type (e.g. `"document"`, `"invoice"`).
    pub resource_type: String,
    /// Target resource identifier (e.g. `"doc-123"`).
    pub resource_id: String,
    /// Arbitrary resource attributes (e.g. `"owner_id"`, `"tenant_id"`, `"classification"`).
    pub resource_attrs: BTreeMap<String, String>,
    /// Arbitrary environmental attributes (e.g. `"region"`, `"network"`, `"mfa_verified"`).
    pub env_attrs: BTreeMap<String, String>,
}

impl AuthzRequest {
    /// Creates a new [`AuthzRequest`] with empty roles and attribute maps.
    pub fn new(
        subject_id: impl Into<String>,
        action: impl Into<String>,
        resource_type: impl Into<String>,
        resource_id: impl Into<String>,
    ) -> Self {
        Self {
            subject_id: subject_id.into(),
            roles: Vec::new(),
            subject_attrs: BTreeMap::new(),
            action: action.into(),
            resource_type: resource_type.into(),
            resource_id: resource_id.into(),
            resource_attrs: BTreeMap::new(),
            env_attrs: BTreeMap::new(),
        }
    }

    /// Appends a role to the subject.
    #[must_use]
    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.roles.push(role.into());
        self
    }

    /// Replaces the subject's role list.
    #[must_use]
    pub fn with_roles<I, S>(mut self, roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.roles = roles.into_iter().map(Into::into).collect();
        self
    }

    /// Inserts a subject attribute `(key, value)`.
    #[must_use]
    pub fn with_subject_attr(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.subject_attrs.insert(key.into(), value.into());
        self
    }

    /// Inserts a resource attribute `(key, value)`.
    #[must_use]
    pub fn with_resource_attr(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.resource_attrs.insert(key.into(), value.into());
        self
    }

    /// Inserts an environment attribute `(key, value)`.
    #[must_use]
    pub fn with_env_attr(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env_attrs.insert(key.into(), value.into());
        self
    }
}

/// Effect produced when an [`AbacPolicy`] matches an [`AuthzRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PolicyEffect {
    /// Permits access unless overridden by any matching [`Self::Deny`] rule.
    Allow,
    /// Unconditionally denies access, overriding any matching [`Self::Allow`] rule.
    Deny,
}

/// Declarative boolean predicate evaluated against an [`AuthzRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Condition {
    /// Matches if `req.action` equals the pattern (or `"*"`, or trailing-`*` prefix).
    ActionMatches(String),
    /// Matches if `req.resource_type` equals the pattern (or `"*"`, or trailing-`*` prefix).
    ResourceTypeMatches(String),
    /// Matches if `req.roles` contains the exact role name.
    HasRole(String),
    /// Matches if `req.subject_attrs[key] == value`.
    SubjectAttrEquals {
        /// Subject attribute key.
        key: String,
        /// Expected exact attribute value.
        value: String,
    },
    /// Matches if `req.resource_attrs[key] == value`.
    ResourceAttrEquals {
        /// Resource attribute key.
        key: String,
        /// Expected exact attribute value.
        value: String,
    },
    /// Matches if `req.subject_id` equals the resource's `"owner_id"` (or `"owner"`) attribute.
    SubjectMatchesResourceOwner,
    /// Matches if subject and resource carry the same non-empty `"tenant_id"` (or `"tenant"`).
    TenantMatches,
    /// Matches if `req.env_attrs[key]` is contained in `allowed_values`.
    EnvAttrIn {
        /// Environment attribute key.
        key: String,
        /// Set of permitted values.
        allowed_values: Vec<String>,
    },
    /// Logical conjunction: matches if every child condition matches.
    All(Vec<Self>),
    /// Logical disjunction: matches if at least one child condition matches.
    Any(Vec<Self>),
    /// Logical negation: matches if the inner condition does not match.
    Not(Box<Self>),
}

impl Condition {
    /// Evaluates this [`Condition`] against `req`.
    pub fn matches(&self, req: &AuthzRequest) -> bool {
        match self {
            Self::ActionMatches(pattern) => wildcard_matches(pattern, &req.action),
            Self::ResourceTypeMatches(pattern) => wildcard_matches(pattern, &req.resource_type),
            Self::HasRole(role) => req.roles.iter().any(|candidate| candidate == role),
            Self::SubjectAttrEquals { key, value } => req
                .subject_attrs
                .get(key)
                .is_some_and(|actual| actual == value),
            Self::ResourceAttrEquals { key, value } => req
                .resource_attrs
                .get(key)
                .is_some_and(|actual| actual == value),
            Self::SubjectMatchesResourceOwner => {
                if req.subject_id.is_empty() {
                    return false;
                }
                let owner = req
                    .resource_attrs
                    .get("owner_id")
                    .or_else(|| req.resource_attrs.get("owner"));
                owner.is_some_and(|o| !o.is_empty() && o == &req.subject_id)
            }
            Self::TenantMatches => {
                let subj_tenant = req
                    .subject_attrs
                    .get("tenant_id")
                    .or_else(|| req.subject_attrs.get("tenant"));
                let res_tenant = req
                    .resource_attrs
                    .get("tenant_id")
                    .or_else(|| req.resource_attrs.get("tenant"));
                match (subj_tenant, res_tenant) {
                    (Some(st), Some(rt)) => !st.is_empty() && st == rt,
                    _ => false,
                }
            }
            Self::EnvAttrIn {
                key,
                allowed_values,
            } => req
                .env_attrs
                .get(key)
                .is_some_and(|actual| allowed_values.iter().any(|allowed| allowed == actual)),
            Self::All(conditions) => conditions.iter().all(|cond| cond.matches(req)),
            Self::Any(conditions) => conditions.iter().any(|cond| cond.matches(req)),
            Self::Not(inner) => !inner.matches(req),
        }
    }
}

/// Named ABAC rule binding a [`PolicyEffect`] to a [`Condition`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbacPolicy {
    /// Stable unique policy identifier reported in [`AuthzDecision::matched_policy_id`].
    pub id: String,
    /// Effect applied when `condition` evaluates to `true`.
    pub effect: PolicyEffect,
    /// Declarative condition predicate.
    pub condition: Condition,
    /// Optional human-readable policy description for audit logs.
    pub description: Option<String>,
}

impl AbacPolicy {
    /// Creates an [`AbacPolicy`] with [`PolicyEffect::Allow`].
    pub fn allow(id: impl Into<String>, condition: Condition) -> Self {
        Self {
            id: id.into(),
            effect: PolicyEffect::Allow,
            condition,
            description: None,
        }
    }

    /// Creates an [`AbacPolicy`] with [`PolicyEffect::Deny`].
    pub fn deny(id: impl Into<String>, condition: Condition) -> Self {
        Self {
            id: id.into(),
            effect: PolicyEffect::Deny,
            condition,
            description: None,
        }
    }

    /// Attaches an optional human-readable description to this policy.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

/// Structured authorization outcome returned by [`AbacEngine::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthzDecision {
    /// `true` iff access is allowed.
    pub allowed: bool,
    /// Final effective decision (`Allow` or `Deny`).
    pub effect: PolicyEffect,
    /// Identifier of the deciding policy (`None` on default-deny).
    pub matched_policy_id: Option<String>,
    /// Human-readable audit reason explaining why the decision was made.
    pub reason: String,
}

impl AuthzDecision {
    /// Converts this decision into `Ok(())` when allowed or
    /// [`AuthRejection::Forbidden`] (`403 Forbidden`) when denied.
    ///
    /// # Errors
    ///
    /// Returns [`AuthRejection::Forbidden`] when `self.allowed` is `false`.
    pub fn into_result(self) -> Result<(), AuthRejection> {
        if self.allowed {
            Ok(())
        } else {
            Err(AuthRejection::Forbidden(self.reason))
        }
    }
}

/// Explicit-deny-wins Attribute-Based Access Control (ABAC) evaluation engine.
#[derive(Debug, Clone, Default)]
pub struct AbacEngine {
    policies: Vec<AbacPolicy>,
}

impl AbacEngine {
    /// Creates an empty [`AbacEngine`] (denies all requests by default).
    pub const fn new() -> Self {
        Self {
            policies: Vec::new(),
        }
    }

    /// Appends an [`AbacPolicy`] in builder style.
    #[must_use]
    pub fn with_policy(mut self, policy: AbacPolicy) -> Self {
        self.policies.push(policy);
        self
    }

    /// Appends an [`AbacPolicy`] in place.
    pub fn add_policy(&mut self, policy: AbacPolicy) {
        self.policies.push(policy);
    }

    /// Returns the registered [`AbacPolicy`] rules in insertion order.
    pub fn policies(&self) -> &[AbacPolicy] {
        &self.policies
    }

    /// Evaluates `req` against all registered policies using **default-deny**
    /// and **explicit-deny-wins** semantics.
    ///
    /// Every policy is inspected so an explicit [`PolicyEffect::Deny`] rule
    /// ALWAYS overrides any matching [`PolicyEffect::Allow`] rule regardless of
    /// registration order.
    pub fn evaluate(&self, req: &AuthzRequest) -> AuthzDecision {
        let mut matched_allow: Option<&AbacPolicy> = None;
        let mut matched_deny: Option<&AbacPolicy> = None;

        for policy in &self.policies {
            if policy.condition.matches(req) {
                match policy.effect {
                    PolicyEffect::Deny => {
                        if matched_deny.is_none() {
                            matched_deny = Some(policy);
                        }
                    }
                    PolicyEffect::Allow => {
                        if matched_allow.is_none() {
                            matched_allow = Some(policy);
                        }
                    }
                }
            }
        }

        if let Some(deny) = matched_deny {
            let reason = deny.description.clone().unwrap_or_else(|| {
                format!(
                    "explicitly denied by policy '{}' for subject '{}' on '{}:{}'",
                    deny.id, req.subject_id, req.resource_type, req.resource_id
                )
            });
            return AuthzDecision {
                allowed: false,
                effect: PolicyEffect::Deny,
                matched_policy_id: Some(deny.id.clone()),
                reason,
            };
        }

        if let Some(allow) = matched_allow {
            let reason = allow.description.clone().unwrap_or_else(|| {
                format!(
                    "allowed by policy '{}' for subject '{}' on '{}:{}'",
                    allow.id, req.subject_id, req.resource_type, req.resource_id
                )
            });
            return AuthzDecision {
                allowed: true,
                effect: PolicyEffect::Allow,
                matched_policy_id: Some(allow.id.clone()),
                reason,
            };
        }

        AuthzDecision {
            allowed: false,
            effect: PolicyEffect::Deny,
            matched_policy_id: None,
            reason: format!(
                "default deny: no matching Allow policy for subject '{}' performing '{}' on '{}:{}'",
                req.subject_id, req.action, req.resource_type, req.resource_id
            ),
        }
    }
}

fn wildcard_matches(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        value.starts_with(prefix)
    } else {
        pattern == value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_engine_defaults_to_deny() {
        let engine = AbacEngine::new();
        let req = AuthzRequest::new("alice", "read", "document", "doc-1");
        let decision = engine.evaluate(&req);
        assert!(!decision.allowed);
        assert_eq!(decision.effect, PolicyEffect::Deny);
        assert_eq!(decision.matched_policy_id, None);
        assert!(decision.into_result().is_err());
    }

    #[test]
    fn explicit_deny_overrides_allow_in_both_orders() {
        let allow = AbacPolicy::allow("allow-admin", Condition::HasRole("admin".to_owned()));
        let deny = AbacPolicy::deny(
            "deny-suspended",
            Condition::SubjectAttrEquals {
                key: "status".to_owned(),
                value: "suspended".to_owned(),
            },
        );

        let req = AuthzRequest::new("alice", "delete", "project", "p-1")
            .with_role("admin")
            .with_subject_attr("status", "suspended");

        let allow_first = AbacEngine::new()
            .with_policy(allow.clone())
            .with_policy(deny.clone());
        let deny_first = AbacEngine::new().with_policy(deny).with_policy(allow);

        for engine in [allow_first, deny_first] {
            let decision = engine.evaluate(&req);
            assert!(!decision.allowed);
            assert_eq!(decision.effect, PolicyEffect::Deny);
            assert_eq!(
                decision.matched_policy_id.as_deref(),
                Some("deny-suspended")
            );
        }
    }
}
