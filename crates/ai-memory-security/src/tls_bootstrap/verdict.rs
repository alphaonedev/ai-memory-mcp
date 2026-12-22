// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! The single listener TLS verdict enum and predicate shared by `serve`,
//! `tls status`, and `doctor` (`#3709`).

use super::types::{
    LeafStatus, RENEWAL_WINDOW_DAYS, SERVER_CERT_FILE, SERVER_KEY_FILE, SOURCE_LOCAL_CA,
    SOURCE_OPERATOR_SUPPLIED,
};

/// F2 (#3709 review, rule (s)) — the ONE decision about the listener's
/// material under the declared shape. The daemon refuses or serves by it
/// ([`crate::daemon_runtime::resolve_tls_material`]); `tls status` and
/// `doctor` RENDER it. There is no second ordering anywhere: operator
/// material (any shape) is judged on its expiry alone; a fleet shape
/// without operator material refuses whatever local material is present;
/// a singleton mints, renews or serves its local leaf.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "verdict", rename_all = "kebab-case")]
pub enum ListenerVerdict {
    /// Singleton, nothing installed: the next boot mints the local CA + leaf.
    MintsLocal,
    /// A locally minted leaf serves; `days` to expiry.
    ServesLocal { days: i64 },
    /// A locally minted leaf inside its renewal window or already expired:
    /// the next boot (or the daily task) re-issues it from the local CA.
    RenewsLocal { days: i64 },
    /// Operator-supplied material serves; renewal is the operator's.
    ServesOperator { days: i64 },
    /// Refuses: a fleet shape with no operator material — nothing
    /// installed, or a locally minted leaf (an unmanaged CA on an estate).
    RefusesFleetNeedsPki { local_present: bool },
    /// Refuses: operator-supplied material has expired; the daemon never
    /// re-issues what it did not mint.
    RefusesOperatorExpired { days_ago: i64 },
    /// Refuses (#3709 F7): `server.pem` is installed under `<key_dir>/tls/`
    /// but its private key `server.key` is MISSING — a broken pair. On EVERY
    /// shape: serving would fall through to the local bootstrap, which mints a
    /// local CA + leaf OVER the installed certificate and serves that
    /// `managed`, while the verdict would falsely attest the installed
    /// certificate is served.
    RefusesCertWithoutKey,
    /// Refuses (#3709 F7): `server.key` is installed under `<key_dir>/tls/`
    /// but its certificate `server.pem` is MISSING — the other half of the
    /// broken pair. Typed refusal on EVERY shape.
    RefusesKeyWithoutCert,
}

impl ListenerVerdict {
    /// `true` when `serve` (without --tls-cert/--tls-key) refuses to bind.
    #[must_use]
    pub const fn refuses(&self) -> bool {
        matches!(
            self,
            Self::RefusesFleetNeedsPki { .. }
                | Self::RefusesOperatorExpired { .. }
                | Self::RefusesCertWithoutKey
                | Self::RefusesKeyWithoutCert
        )
    }

    /// The material's source word: `absent`, `local-ca` or `operator-supplied`.
    #[must_use]
    pub const fn source(&self) -> &'static str {
        match self {
            Self::MintsLocal => "absent",
            Self::ServesLocal { .. } | Self::RenewsLocal { .. } => SOURCE_LOCAL_CA,
            Self::ServesOperator { .. } | Self::RefusesOperatorExpired { .. } => {
                SOURCE_OPERATOR_SUPPLIED
            }
            Self::RefusesFleetNeedsPki { local_present } => {
                if *local_present {
                    SOURCE_LOCAL_CA
                } else {
                    "absent"
                }
            }
            // #3709 F7 — a cert without its key is the operator-import-
            // missing-key shape (a local mint always writes both); a key
            // without its cert has no certificate to attribute a source to.
            Self::RefusesCertWithoutKey => SOURCE_OPERATOR_SUPPLIED,
            Self::RefusesKeyWithoutCert => "absent",
        }
    }

    /// The one-line operator rendering, with the fix when refusing.
    #[must_use]
    pub fn render(&self, shape: crate::config::shape::DeploymentShape) -> String {
        match self {
            Self::MintsLocal => "no certificate installed: the next boot mints a local CA and \
                                 server certificate under <key_dir>/tls/ (or run `ai-memory tls \
                                 init` now)"
                .to_string(),
            Self::ServesLocal { days } => {
                format!("encrypted as required for shape {shape}; {days} day(s) to expiry")
            }
            Self::RenewsLocal { days } => format!(
                "encrypted as required for shape {shape}; the local leaf has {days} day(s) to \
                 expiry (renewal window {RENEWAL_WINDOW_DAYS} days) and is re-issued from the \
                 local CA at the next boot or by the daily task"
            ),
            Self::ServesOperator { days } => format!(
                "encrypted as required for shape {shape}; operator-supplied certificate, {days} \
                 day(s) to expiry (not renewed by the daemon: {})",
                crate::transit_encryption::REMEDY_TLS_RENEW
            ),
            Self::RefusesFleetNeedsPki { local_present } => format!(
                "{} `{}` declares a fleet shape: the next boot REFUSES. Fix: {}",
                if *local_present {
                    "the installed certificate was minted by the local CA but"
                } else {
                    "no operator certificate is installed and"
                },
                shape.config_line(),
                crate::transit_encryption::REMEDY_ENTERPRISE_PKI
            ),
            Self::RefusesOperatorExpired { days_ago } => format!(
                "operator-supplied certificate EXPIRED {days_ago} day(s) ago: the next boot \
                 REFUSES. Fix: {}",
                crate::transit_encryption::REMEDY_TLS_RENEW
            ),
            Self::RefusesCertWithoutKey => format!(
                "the certificate `{SERVER_CERT_FILE}` is installed under <key_dir>/tls/ but its \
                 private key `{SERVER_KEY_FILE}` is MISSING: the next boot REFUSES rather than \
                 mint a local certificate OVER it (which would falsely attest the installed \
                 certificate is being served). Fix: {}",
                crate::transit_encryption::REMEDY_SUPPLY_TLS
            ),
            Self::RefusesKeyWithoutCert => format!(
                "the private key `{SERVER_KEY_FILE}` is installed under <key_dir>/tls/ but its \
                 certificate `{SERVER_CERT_FILE}` is MISSING: the next boot REFUSES. Fix: {}",
                crate::transit_encryption::REMEDY_SUPPLY_TLS
            ),
        }
    }
}

/// The ONE predicate behind [`ListenerVerdict`] (see there for the order).
#[must_use]
pub fn listener_verdict(
    status: &LeafStatus,
    shape: crate::config::shape::DeploymentShape,
) -> ListenerVerdict {
    // #3709 F7 — the verdict sees the KEY as well as the certificate. A broken
    // pair is a typed refusal on EVERY shape, BEFORE any serve / mint / shape
    // decision: a lone `server.pem` would otherwise fall through to the local
    // bootstrap (`resolve_local_material` -> `ensure_local_tls`), which mints a
    // local CA + leaf OVER it and serves that `managed`, while this verdict
    // falsely attests the installed certificate is served.
    if status.present && !status.key_present {
        return ListenerVerdict::RefusesCertWithoutKey;
    }
    if status.key_present && !status.present {
        return ListenerVerdict::RefusesKeyWithoutCert;
    }
    let days = status.days_remaining.unwrap_or_default();
    if status.present && status.operator_supplied {
        return if days < 0 {
            ListenerVerdict::RefusesOperatorExpired { days_ago: -days }
        } else {
            ListenerVerdict::ServesOperator { days }
        };
    }
    if shape != crate::config::shape::DeploymentShape::Singleton {
        return ListenerVerdict::RefusesFleetNeedsPki {
            local_present: status.present,
        };
    }
    if !status.present {
        return ListenerVerdict::MintsLocal;
    }
    if status.within_renewal_window {
        ListenerVerdict::RenewsLocal { days }
    } else {
        ListenerVerdict::ServesLocal { days }
    }
}
