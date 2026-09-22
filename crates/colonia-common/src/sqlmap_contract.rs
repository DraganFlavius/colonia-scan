//! Contracts for delegating **active** SQLi confirmation to sqlmap.
//!
//! Unlike passive observation (HTTP GET, DNS TXT, TLS handshake), driving
//! sqlmap is an active exploitation action. Callers must satisfy
//! [`crate::scope::assert_in_scope`] **and**
//! [`crate::scope::assert_active_exploitation_authorized`] before using these
//! types to invoke the tool. See `CONTRACT.md`.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Structural ceiling on sqlmap `--risk`. Safety, not thoroughness.
///
/// `risk > 1` is refused at [`SqlmapScanConfig`] construction **and** on
/// deserialize — not a comment that callers could ignore. Higher risk
/// levels enable more aggressive (and potentially destructive) payloads;
/// Colonia will not construct or accept a config that asks for them.
pub const SQLMAP_MAX_RISK: u8 = 1;

/// Inclusive lower bound for sqlmap `--level` (thoroughness).
pub const SQLMAP_MIN_LEVEL: u8 = 1;

/// Inclusive upper bound for sqlmap `--level` (thoroughness, not safety).
pub const SQLMAP_MAX_LEVEL: u8 = 3;

/// Why [`SqlmapScanConfig::new`] refused to build a config.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SqlmapConfigError {
    #[error(
        "sqlmap risk={risk} exceeds Colonia's structural ceiling of {max} \
         (risk is a safety limit, not a thoroughness dial)"
    )]
    RiskAboveCeiling { risk: u8, max: u8 },
    #[error("sqlmap level={level} is out of allowed range {min}..={max}")]
    LevelOutOfRange { level: u8, min: u8, max: u8 },
    #[error("sqlmap target_url must be non-empty")]
    EmptyTargetUrl,
    #[error("sqlmap parameter must be non-empty")]
    EmptyParameter,
}

/// Validated sqlmap scan parameters.
///
/// Fields are private so a caller cannot construct
/// `SqlmapScanConfig { risk: 3, .. }` and bypass the ceiling. Use
/// [`SqlmapScanConfig::new`]. Deserialize also routes through the same
/// validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SqlmapScanConfig {
    target_url: String,
    parameter: String,
    risk: u8,
    level: u8,
}

impl SqlmapScanConfig {
    /// Build a config, refusing `risk > `[`SQLMAP_MAX_RISK`] and levels
    /// outside [`SQLMAP_MIN_LEVEL`]..=[`SQLMAP_MAX_LEVEL`].
    pub fn new(
        target_url: impl Into<String>,
        parameter: impl Into<String>,
        risk: u8,
        level: u8,
    ) -> Result<Self, SqlmapConfigError> {
        let target_url = target_url.into();
        let parameter = parameter.into();
        if target_url.is_empty() {
            return Err(SqlmapConfigError::EmptyTargetUrl);
        }
        if parameter.is_empty() {
            return Err(SqlmapConfigError::EmptyParameter);
        }
        if risk > SQLMAP_MAX_RISK {
            return Err(SqlmapConfigError::RiskAboveCeiling {
                risk,
                max: SQLMAP_MAX_RISK,
            });
        }
        if !(SQLMAP_MIN_LEVEL..=SQLMAP_MAX_LEVEL).contains(&level) {
            return Err(SqlmapConfigError::LevelOutOfRange {
                level,
                min: SQLMAP_MIN_LEVEL,
                max: SQLMAP_MAX_LEVEL,
            });
        }
        Ok(Self {
            target_url,
            parameter,
            risk,
            level,
        })
    }

    pub fn target_url(&self) -> &str {
        &self.target_url
    }

    pub fn parameter(&self) -> &str {
        &self.parameter
    }

    pub fn risk(&self) -> u8 {
        self.risk
    }

    pub fn level(&self) -> u8 {
        self.level
    }
}

impl<'de> Deserialize<'de> for SqlmapScanConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            target_url: String,
            parameter: String,
            risk: u8,
            level: u8,
        }
        let raw = Raw::deserialize(deserializer)?;
        SqlmapScanConfig::new(raw.target_url, raw.parameter, raw.risk, raw.level)
            .map_err(D::Error::custom)
    }
}

/// Outcome of one sqlmap scan against a single parameter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqlmapScanResult {
    pub injectable: bool,
    pub dbms: Option<String>,
    pub technique: Option<String>,
    /// Full tool response (e.g. sqlmapapi `/scan/{id}/data` JSON) retained
    /// for evidence; not interpreted beyond the typed fields above.
    pub raw_result_json: Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_above_ceiling_is_refused() {
        let err = SqlmapScanConfig::new("http://x/product?id=1", "id", 2, 1).unwrap_err();
        assert_eq!(
            err,
            SqlmapConfigError::RiskAboveCeiling {
                risk: 2,
                max: SQLMAP_MAX_RISK
            }
        );
    }

    #[test]
    fn risk_at_ceiling_is_accepted() {
        let cfg = SqlmapScanConfig::new("http://x/product?id=1", "id", SQLMAP_MAX_RISK, 3).unwrap();
        assert_eq!(cfg.risk(), SQLMAP_MAX_RISK);
        assert_eq!(cfg.level(), 3);
        assert_eq!(cfg.parameter(), "id");
    }

    #[test]
    fn level_out_of_range_is_refused() {
        assert!(matches!(
            SqlmapScanConfig::new("http://x/", "id", 1, 0),
            Err(SqlmapConfigError::LevelOutOfRange { .. })
        ));
        assert!(matches!(
            SqlmapScanConfig::new("http://x/", "id", 1, 4),
            Err(SqlmapConfigError::LevelOutOfRange { .. })
        ));
    }

    #[test]
    fn deserialize_refuses_risk_above_ceiling() {
        let err = serde_json::from_str::<SqlmapScanConfig>(
            r#"{"target_url":"http://x/","parameter":"id","risk":3,"level":1}"#,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("risk=3") || err.to_string().contains("ceiling"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn round_trip_serde_preserves_validated_config() {
        let cfg = SqlmapScanConfig::new("http://x/product?id=1", "id", 1, 2).unwrap();
        let json = serde_json::to_string(&cfg).unwrap();
        let back: SqlmapScanConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, back);
    }
}
