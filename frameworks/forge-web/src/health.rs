//! Pluggable health check contracts and structured JSON health reporting for
//! `forge-web` applications.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use std::sync::Arc;

use forge_foundation::Result;
use forge_http::{HttpResponse, StatusCode};
use serde::{Deserialize, Serialize};

/// Heap-allocated future returned by [`HealthCheck::check`].
pub type HealthCheckFuture<'a> = Pin<Box<dyn Future<Output = HealthCheckResult> + Send + 'a>>;

/// Aggregate or individual health state reported by a health check endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HealthStatus {
    /// Service or dependency is operating normally.
    Healthy,
    /// Service is operational with non-fatal degradation.
    Degraded,
    /// Service or required dependency is unavailable.
    Unhealthy,
}

impl HealthStatus {
    /// Returns the canonical status label (`"Healthy"`, `"Degraded"`, or `"Unhealthy"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Degraded => "Degraded",
            Self::Unhealthy => "Unhealthy",
        }
    }

    /// Maps this [`HealthStatus`] to an HTTP status code (`200 OK` for
    /// `Healthy`/`Degraded`, `503 Service Unavailable` for `Unhealthy`).
    pub const fn http_status(self) -> StatusCode {
        match self {
            Self::Healthy | Self::Degraded => StatusCode::OK,
            Self::Unhealthy => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

impl fmt::Display for HealthStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result produced by a single [`HealthCheck`] probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheckResult {
    /// Logical identifier of the health check.
    pub name: String,
    /// Observed [`HealthStatus`].
    pub status: HealthStatus,
    /// Optional human-readable diagnostic detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl HealthCheckResult {
    /// Creates a [`HealthStatus::Healthy`] result for `name`.
    pub fn healthy(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: HealthStatus::Healthy,
            detail: None,
        }
    }

    /// Creates a [`HealthStatus::Degraded`] result for `name` with diagnostic detail.
    pub fn degraded(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: HealthStatus::Degraded,
            detail: Some(detail.into()),
        }
    }

    /// Creates a [`HealthStatus::Unhealthy`] result for `name` with diagnostic detail.
    pub fn unhealthy(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: HealthStatus::Unhealthy,
            detail: Some(detail.into()),
        }
    }

    /// Attaches an optional diagnostic detail message.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

/// Structured JSON payload returned by a `forge-web` health endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    /// Overall aggregated status across all registered checks.
    pub status: HealthStatus,
    /// Service name reporting health.
    pub service: String,
    /// Individual health check results in registration order.
    pub checks: Vec<HealthCheckResult>,
}

/// Object-safe async health check trait registered on [`crate::WebAppBuilder`].
pub trait HealthCheck: Send + Sync + 'static {
    /// Returns the human-readable name of this check.
    fn name(&self) -> &str;

    /// Evaluates the current health of the target subsystem or dependency.
    fn check(&self) -> HealthCheckFuture<'_>;
}

pub(crate) async fn evaluate_health_report(
    service_name: &str,
    checks: &[Arc<dyn HealthCheck>],
) -> Result<HttpResponse> {
    let mut results = Vec::with_capacity(checks.len());
    let mut overall = HealthStatus::Healthy;

    for check in checks {
        let res = check.check().await;
        if res.status > overall {
            overall = res.status;
        }
        results.push(res);
    }

    let report = HealthReport {
        status: overall,
        service: service_name.to_owned(),
        checks: results,
    };

    HttpResponse::json(overall.http_status(), &report)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StaticCheck {
        name: &'static str,
        status: HealthStatus,
    }

    impl HealthCheck for StaticCheck {
        fn name(&self) -> &str {
            self.name
        }

        fn check(&self) -> HealthCheckFuture<'_> {
            let name = self.name;
            let status = self.status;
            Box::pin(async move {
                match status {
                    HealthStatus::Healthy => HealthCheckResult::healthy(name),
                    HealthStatus::Degraded => HealthCheckResult::degraded(name, "high latency"),
                    HealthStatus::Unhealthy => HealthCheckResult::unhealthy(name, "unreachable"),
                }
            })
        }
    }

    #[tokio::test]
    async fn health_report_aggregates_worst_status_and_http_code() -> Result<()> {
        let healthy_checks: Vec<Arc<dyn HealthCheck>> = vec![Arc::new(StaticCheck {
            name: "db",
            status: HealthStatus::Healthy,
        })];
        let resp = evaluate_health_report("demo-svc", &healthy_checks).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        let report: HealthReport = resp.json_body()?;
        assert_eq!(report.status, HealthStatus::Healthy);
        assert_eq!(report.service, "demo-svc");
        assert_eq!(report.checks.len(), 1);

        let unhealthy_checks: Vec<Arc<dyn HealthCheck>> = vec![
            Arc::new(StaticCheck {
                name: "cache",
                status: HealthStatus::Degraded,
            }),
            Arc::new(StaticCheck {
                name: "db",
                status: HealthStatus::Unhealthy,
            }),
        ];
        let resp_unhealthy = evaluate_health_report("demo-svc", &unhealthy_checks).await?;
        assert_eq!(resp_unhealthy.status(), StatusCode::SERVICE_UNAVAILABLE);
        let report_unhealthy: HealthReport = resp_unhealthy.json_body()?;
        assert_eq!(report_unhealthy.status, HealthStatus::Unhealthy);
        assert_eq!(report_unhealthy.checks.len(), 2);
        Ok(())
    }
}
