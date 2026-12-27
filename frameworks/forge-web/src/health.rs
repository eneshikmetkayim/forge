//! Pluggable health check contracts, structured [`HealthRegistry`] for
//! liveness (`/health/live`) and readiness (`/health/ready`) probes, and JSON
//! health reporting for `forge-web` applications.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use forge_foundation::Result;
use forge_http::{HttpResponse, StatusCode};
use serde::{Deserialize, Serialize};

/// Default HTTP path for the liveness probe endpoint.
pub const HEALTH_LIVE_PATH: &str = "/health/live";
/// Default HTTP path for the readiness probe endpoint.
pub const HEALTH_READY_PATH: &str = "/health/ready";

/// Shared list of type-erased [`HealthCheck`] implementations.
pub(crate) type HealthCheckList = Vec<Arc<dyn HealthCheck>>;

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
    /// Measured execution latency of this check in milliseconds.
    #[serde(default)]
    pub latency_ms: u64,
}

impl HealthCheckResult {
    /// Creates a [`HealthStatus::Healthy`] result for `name`.
    pub fn healthy(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: HealthStatus::Healthy,
            detail: None,
            latency_ms: 0,
        }
    }

    /// Creates a [`HealthStatus::Degraded`] result for `name` with diagnostic detail.
    pub fn degraded(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: HealthStatus::Degraded,
            detail: Some(detail.into()),
            latency_ms: 0,
        }
    }

    /// Creates a [`HealthStatus::Unhealthy`] result for `name` with diagnostic detail.
    pub fn unhealthy(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: HealthStatus::Unhealthy,
            detail: Some(detail.into()),
            latency_ms: 0,
        }
    }

    /// Attaches an optional diagnostic detail message.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Sets the reported check latency in milliseconds.
    #[must_use]
    pub const fn with_latency_ms(mut self, latency_ms: u64) -> Self {
        self.latency_ms = latency_ms;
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

/// Object-safe async health check trait registered on [`crate::WebAppBuilder`]
/// or [`HealthRegistry`].
pub trait HealthCheck: Send + Sync + 'static {
    /// Returns the human-readable name of this check.
    fn name(&self) -> &str;

    /// Evaluates the current health of the target subsystem or dependency.
    fn check(&self) -> HealthCheckFuture<'_>;
}

/// Structured registry separating process liveness checks (`/health/live`) from
/// dependency readiness checks (`/health/ready`).
#[derive(Clone, Default)]
pub struct HealthRegistry {
    service_name: String,
    liveness_checks: Vec<Arc<dyn HealthCheck>>,
    readiness_checks: Vec<Arc<dyn HealthCheck>>,
}

impl HealthRegistry {
    /// Creates an empty [`HealthRegistry`] for `service_name`.
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
            liveness_checks: Vec::new(),
            readiness_checks: Vec::new(),
        }
    }

    /// Returns the configured service name.
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    /// Registers a dependency readiness check in place.
    pub fn register_readiness<C: HealthCheck>(&mut self, check: C) {
        self.readiness_checks.push(Arc::new(check));
    }

    /// Registers a process liveness check in place.
    pub fn register_liveness<C: HealthCheck>(&mut self, check: C) {
        self.liveness_checks.push(Arc::new(check));
    }

    /// Builder-style helper adding a dependency readiness check.
    #[must_use]
    pub fn with_readiness_check<C: HealthCheck>(mut self, check: C) -> Self {
        self.register_readiness(check);
        self
    }

    /// Builder-style helper adding a process liveness check.
    #[must_use]
    pub fn with_liveness_check<C: HealthCheck>(mut self, check: C) -> Self {
        self.register_liveness(check);
        self
    }

    /// Returns the registered liveness checks.
    pub fn liveness_checks(&self) -> &[Arc<dyn HealthCheck>] {
        &self.liveness_checks
    }

    /// Returns the registered readiness checks.
    pub fn readiness_checks(&self) -> &[Arc<dyn HealthCheck>] {
        &self.readiness_checks
    }

    /// Evaluates liveness checks into a [`HealthReport`].
    ///
    /// When no explicit liveness checks are registered, reports a single
    /// `Healthy` `"process"` check confirming the runtime is alive.
    pub async fn evaluate_liveness(&self) -> HealthReport {
        if self.liveness_checks.is_empty() {
            return HealthReport {
                status: HealthStatus::Healthy,
                service: self.service_name.clone(),
                checks: vec![HealthCheckResult::healthy("process").with_detail("process alive")],
            };
        }
        evaluate_checks(&self.service_name, &self.liveness_checks).await
    }

    /// Evaluates all registered readiness dependency checks into a [`HealthReport`].
    pub async fn evaluate_readiness(&self) -> HealthReport {
        evaluate_checks(&self.service_name, &self.readiness_checks).await
    }

    /// Evaluates liveness probes and serializes the [`HealthReport`] as an
    /// [`HttpResponse`] (`200 OK` while alive, `503` if an explicit liveness
    /// probe reports `Unhealthy`).
    ///
    /// # Errors
    ///
    /// Propagates JSON serialization errors from [`HttpResponse::json`].
    pub async fn liveness_response(&self) -> Result<HttpResponse> {
        let report = self.evaluate_liveness().await;
        HttpResponse::json(report.status.http_status(), &report)
    }

    /// Evaluates readiness probes and serializes the [`HealthReport`] as an
    /// [`HttpResponse`] (`200 OK` when healthy/degraded, `503 Service Unavailable`
    /// when any dependency check is `Unhealthy`).
    ///
    /// # Errors
    ///
    /// Propagates JSON serialization errors from [`HttpResponse::json`].
    pub async fn readiness_response(&self) -> Result<HttpResponse> {
        let report = self.evaluate_readiness().await;
        HttpResponse::json(report.status.http_status(), &report)
    }

    pub(crate) fn into_parts(self) -> (String, HealthCheckList, HealthCheckList) {
        (
            self.service_name,
            self.liveness_checks,
            self.readiness_checks,
        )
    }
}

impl fmt::Debug for HealthRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let live_names: Vec<&str> = self.liveness_checks.iter().map(|c| c.name()).collect();
        let ready_names: Vec<&str> = self.readiness_checks.iter().map(|c| c.name()).collect();
        f.debug_struct("HealthRegistry")
            .field("service_name", &self.service_name)
            .field("liveness_checks", &live_names)
            .field("readiness_checks", &ready_names)
            .finish()
    }
}

pub(crate) async fn evaluate_checks(
    service_name: &str,
    checks: &[Arc<dyn HealthCheck>],
) -> HealthReport {
    let mut results = Vec::with_capacity(checks.len());
    let mut overall = HealthStatus::Healthy;

    for check in checks {
        let started = Instant::now();
        let mut res = check.check().await;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if res.latency_ms == 0 {
            res.latency_ms = elapsed_ms;
        }
        if res.status > overall {
            overall = res.status;
        }
        results.push(res);
    }

    HealthReport {
        status: overall,
        service: service_name.to_owned(),
        checks: results,
    }
}

pub(crate) async fn evaluate_health_report(
    service_name: &str,
    checks: &[Arc<dyn HealthCheck>],
) -> Result<HttpResponse> {
    let report = evaluate_checks(service_name, checks).await;
    HttpResponse::json(report.status.http_status(), &report)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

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

    struct ToggleCheck {
        name: &'static str,
        healthy: Arc<AtomicBool>,
    }

    impl HealthCheck for ToggleCheck {
        fn name(&self) -> &str {
            self.name
        }

        fn check(&self) -> HealthCheckFuture<'_> {
            let name = self.name;
            let ok = self.healthy.load(Ordering::SeqCst);
            Box::pin(async move {
                if ok {
                    HealthCheckResult::healthy(name).with_detail("connected")
                } else {
                    HealthCheckResult::unhealthy(name, "dependency offline")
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

    #[tokio::test]
    async fn health_registry_separates_liveness_from_readiness_transitions() -> Result<()> {
        let db_ok = Arc::new(AtomicBool::new(true));
        let registry = HealthRegistry::new("orders-svc").with_readiness_check(ToggleCheck {
            name: "primary-db",
            healthy: Arc::clone(&db_ok),
        });

        let live_ok = registry.liveness_response().await?;
        assert_eq!(live_ok.status(), StatusCode::OK);
        let live_report: HealthReport = live_ok.json_body()?;
        assert_eq!(live_report.status, HealthStatus::Healthy);
        assert_eq!(live_report.checks[0].name, "process");

        let ready_ok = registry.readiness_response().await?;
        assert_eq!(ready_ok.status(), StatusCode::OK);
        let ready_report: HealthReport = ready_ok.json_body()?;
        assert_eq!(ready_report.status, HealthStatus::Healthy);

        // Flip dependency unhealthy -> liveness stays 200 OK, readiness becomes 503.
        db_ok.store(false, Ordering::SeqCst);

        let live_still_ok = registry.liveness_response().await?;
        assert_eq!(live_still_ok.status(), StatusCode::OK);

        let ready_fail = registry.readiness_response().await?;
        assert_eq!(ready_fail.status(), StatusCode::SERVICE_UNAVAILABLE);
        let fail_report: HealthReport = ready_fail.json_body()?;
        assert_eq!(fail_report.status, HealthStatus::Unhealthy);
        assert_eq!(
            fail_report.checks[0].detail.as_deref(),
            Some("dependency offline")
        );
        Ok(())
    }
}
