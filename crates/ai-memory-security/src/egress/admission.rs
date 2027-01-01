// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Inference-plane target classification, DNS resolution, and admission gate.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::num::NonZeroU16;

use super::policy::{ENV_INFERENCE_EGRESS, EgressClass, EgressDecision, InferenceEgressMode};

/// Whether `base_url`'s host is a loopback / localhost target — i.e. local
/// inference that ships nothing off-host. Best-effort host parse: a URL
/// whose host cannot be extracted is treated as NON-loopback (fail-closed
/// for the `loopback-only` / `deny` postures — an unparseable target is
/// refused rather than assumed local).
#[must_use]
pub fn target_is_loopback(base_url: &str) -> bool {
    let Some(host) = host_of(base_url) else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    if matches!(host.as_str(), "localhost" | "localhost.localdomain") {
        return true;
    }
    // IPv6 literals arrive bracketed (`[::1]`); strip the brackets.
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback() || v4.is_unspecified(),
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback() || v6.is_unspecified(),
        Err(_) => false,
    }
}

/// Extract the host from a `scheme://[user@]host[:port][/path]` base URL.
/// Returns `None` when no authority can be found.
fn host_of(base_url: &str) -> Option<String> {
    // #8656: use the connection parser, as the inference pin already does (#8650).
    // ERRORS-04: parse failure or an absent host remains None, never loopback.
    reqwest::Url::parse(base_url)
        .ok()?
        .host_str()
        .map(str::to_owned)
}

/// The pure inference-plane egress gate. Given the resolved posture, the
/// egress class, and the resolved target base URL, decide whether the
/// egress is permitted.
///
/// This is side-effect-free and the single SSOT for the decision — the
/// enforcement chokepoints and any audit re-evaluation both call it so the
/// logic cannot drift between "did we refuse?" and "what do we audit?".
/// #3823 — the config-time transit-encryption floor's egress-layer BACKSTOP. A
/// plaintext `http://` endpoint to a NON-LOOPBACK host would ship memory content
/// off the host UNENCRYPTED. This catches the env / CLI / hot-swap base_url that
/// bypasses config validation (MEASURED: `build_llm_client` / `build_embedder` /
/// `reload` resolve from env and route the resolved base_url through
/// [`evaluate_inference_egress`]). Loopback stays the PINNED allowed-path control
/// (the loopback-INCLUDED standard is #3824, deferred past v1.0.0).
///
/// The scheme judgement is the SSOT
/// [`crate::transit_encryption::url_is_plaintext_http`] and the boundary is
/// [`target_is_loopback`] — this module grows no second predicate. Returns
/// `Some(Refuse)` naming the plaintext scheme and the `https` fix (the target
/// field carries the non-secret base URL) when the endpoint is off-host
/// plaintext; `None` otherwise.
fn refuse_offhost_plaintext_inference_egress(
    class: EgressClass,
    base_url: &str,
) -> Option<EgressDecision> {
    if crate::transit_encryption::url_is_plaintext_http(base_url) && !target_is_loopback(base_url) {
        Some(EgressDecision::Refuse {
            class,
            target: base_url.to_string(),
            reason: format!(
                "inference-plane egress refused: the target uses the plaintext `http` \
                 scheme to a non-loopback host, so memory content for {class} would leave \
                 the host UNENCRYPTED. Use an `https://` endpoint (or a local \
                 TLS-terminating proxy); a loopback endpoint over http is permitted.",
                class = class.as_str()
            ),
        })
    } else {
        None
    }
}

#[must_use]
pub fn evaluate_inference_egress(
    mode: InferenceEgressMode,
    class: EgressClass,
    base_url: &str,
) -> EgressDecision {
    use ai_memory_core::trust_kernel::egress_and_screen::{
        EgressPolicyMode, evaluate_egress_policy,
    };
    let is_plaintext_http = crate::transit_encryption::url_is_plaintext_http(base_url);
    let is_loopback = target_is_loopback(base_url);
    match mode {
        InferenceEgressMode::Allow
        | InferenceEgressMode::Deny
        | InferenceEgressMode::LoopbackOnly => {
            let policy_mode = match mode {
                InferenceEgressMode::Allow => EgressPolicyMode::Allow,
                InferenceEgressMode::Deny => EgressPolicyMode::Deny,
                InferenceEgressMode::LoopbackOnly => EgressPolicyMode::LoopbackOnly,
                InferenceEgressMode::InternalOnly => unreachable!(),
            };
            if evaluate_egress_policy(policy_mode, is_plaintext_http, is_loopback) {
                EgressDecision::Allow
            } else {
                match mode {
                    InferenceEgressMode::Allow => refuse_offhost_plaintext_inference_egress(
                        class, base_url,
                    )
                    .unwrap_or_else(|| EgressDecision::Refuse {
                        class,
                        target: base_url.to_string(),
                        reason: format!(
                            "inference-plane egress refused: off-host plaintext HTTP is \
                                     forbidden ({class})",
                            class = class.as_str()
                        ),
                    }),
                    InferenceEgressMode::Deny => EgressDecision::Refuse {
                        class,
                        target: base_url.to_string(),
                        reason: format!(
                            "inference-plane egress refused: {ENV_INFERENCE_EGRESS}=deny (no memory \
                             content may leave the host for {class})",
                            class = class.as_str()
                        ),
                    },
                    InferenceEgressMode::LoopbackOnly => EgressDecision::Refuse {
                        class,
                        target: base_url.to_string(),
                        reason: format!(
                            "inference-plane egress refused: {ENV_INFERENCE_EGRESS}=loopback-only \
                             but target is not loopback ({class})",
                            class = class.as_str()
                        ),
                    },
                    InferenceEgressMode::InternalOnly => unreachable!(),
                }
            }
        }
        // #3822 (A5) — TLS-first, then a NAME-based best-effort: an IP-literal
        // host classifies without DNS; a hostname cannot, so the name-based
        // path fails CLOSED and directs callers at `admit_inference_target`
        // (the resolving entry point). The chokepoints use `admit_*`, so this
        // arm is a defensive default, never the primary path.
        InferenceEgressMode::InternalOnly => {
            if let Some(refusal) = refuse_offhost_plaintext_inference_egress(class, base_url) {
                return refusal;
            }
            match host_ip_literal(base_url) {
                Some(ip) if addr_is_internal(ip) => EgressDecision::Allow,
                Some(_) => EgressDecision::Refuse {
                    class,
                    target: base_url.to_string(),
                    reason: format!(
                        "inference-plane egress refused: {ENV_INFERENCE_EGRESS}=internal-only \
                         but target IP literal is not an internal address ({class})",
                        class = class.as_str()
                    ),
                },
                None => EgressDecision::Refuse {
                    class,
                    target: base_url.to_string(),
                    reason: format!(
                        "inference-plane egress refused: {ENV_INFERENCE_EGRESS}=internal-only \
                         requires DNS resolution of the target host to classify it; the \
                         name-based gate fails closed ({class}) — use admit_inference_target",
                        class = class.as_str()
                    ),
                },
            }
        }
    }
}

/// #3822 — parse `base_url`'s host as an IP literal (bracket-stripped), or
/// `None` for a DNS name. Used by the name-based [`evaluate_inference_egress`]
/// `InternalOnly` arm (an IP-literal target classifies without DNS).
fn host_ip_literal(base_url: &str) -> Option<IpAddr> {
    let host = host_of(base_url)?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<IpAddr>().ok()
}

/// #3822 — an address is INTERNAL iff, after `normalize_ip`, it is loopback /
/// RFC1918 / RFC4193 ULA / RFC6598 CGNAT AND is not link-local/multicast/
/// broadcast/unspecified AND is not a known cloud-metadata literal. The
/// metadata check runs FIRST so `100.100.100.200` (inside the CGNAT /10) is
/// refused — "metadata beats CGNAT". Reuses the subscriptions SSRF
/// sub-predicates (#3822 A4) so egress and the webhook guard share one
/// specificity leg.
fn addr_is_internal(ip: IpAddr) -> bool {
    use crate::models::ip_classify::{
        is_cgnat, is_link_local_or_special, is_metadata_literal, is_rfc1918_or_ula, normalize_ip,
    };
    let ip = normalize_ip(ip);
    if is_metadata_literal(ip) {
        return false;
    }
    if is_link_local_or_special(ip) {
        return false;
    }
    ip.is_loopback() || is_rfc1918_or_ula(ip) || is_cgnat(ip)
}

/// #3822 (A2) — the PURE resolved inference-egress gate: given the posture,
/// class, target URL, and the addresses the target resolves to, decide. This
/// is the pin surface — the tests inject `addrs`, so the decision is
/// side-effect-free and DNS-free. `Allow` / `LoopbackOnly` / `Deny` ignore
/// `addrs` and delegate to the name-based SSOT; `InternalOnly` requires EVERY
/// address to be internal (empty set fails closed) after a TLS-first refusal.
#[must_use]
pub fn evaluate_inference_egress_resolved(
    mode: InferenceEgressMode,
    class: EgressClass,
    url: &str,
    addrs: &[SocketAddr],
) -> EgressDecision {
    match mode {
        InferenceEgressMode::InternalOnly => {
            // A5 — refuse off-host plaintext http FIRST (loopback http stays permitted).
            if let Some(refusal) = refuse_offhost_plaintext_inference_egress(class, url) {
                return refusal;
            }
            if addrs.is_empty() {
                return EgressDecision::Refuse {
                    class,
                    target: url.to_string(),
                    reason: format!(
                        "inference-plane egress refused: {ENV_INFERENCE_EGRESS}=internal-only \
                         and the target resolved to NO addresses — failing closed ({class})",
                        class = class.as_str()
                    ),
                };
            }
            if addrs.iter().all(|sa| addr_is_internal(sa.ip())) {
                EgressDecision::Allow
            } else {
                EgressDecision::Refuse {
                    class,
                    target: url.to_string(),
                    reason: format!(
                        "inference-plane egress refused: {ENV_INFERENCE_EGRESS}=internal-only \
                         but the target resolves to a NON-internal address (public / DNS-rebind / \
                         cloud-metadata literal) — every resolved address must be loopback / \
                         RFC1918 / ULA / CGNAT ({class})",
                        class = class.as_str()
                    ),
                }
            }
        }
        // The name-based postures ignore the resolved addresses.
        _ => evaluate_inference_egress(mode, class, url),
    }
}

/// #3822 (A2) — a target admitted for pinning under [`InferenceEgressMode::InternalOnly`].
/// `host` is the canonical `reqwest::Url::host_str()` value; `addrs` are
/// the boot-resolved addresses to pin. IPv6 host strings retain their brackets.
#[derive(Debug, Clone)]
pub struct PinnedTarget {
    /// The resolved host string (reqwest resolve key).
    pub host: String,
    /// The boot-resolved socket addresses to pin.
    pub addrs: Vec<SocketAddr>,
}

/// #8650: retain the HTTP/HTTPS policy while using the connection parser's port.
/// PERF-15 / ERRORS-09: a validated nonzero port prevents a pin to port zero.
fn inference_scheme_port(url: &reqwest::Url) -> Option<NonZeroU16> {
    match url.scheme() {
        "http" | "https" => url.port_or_known_default().and_then(NonZeroU16::new),
        _ => None,
    }
}

/// #3822 (A2) — resolve the URL's authority to socket addresses. An IP literal
/// resolves without DNS; a hostname uses the system resolver. Failure / empty
/// set is an `Err` (fail CLOSED — `AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL` does
/// NOT apply on this lane). Returns `(resolved_host, addrs)`.
fn resolve_inference_authority(url: &str) -> Result<(String, Vec<SocketAddr>), String> {
    // #8650: admission and reqwest must interpret the same authority. A second
    // hand-written parser can classify one host while the client connects to another.
    // ERRORS-15: retain the parse cause without including the credential-bearing URL.
    let parsed = reqwest::Url::parse(url)
        .map_err(|error| format!("invalid inference target URL: {error}"))?;
    let port = inference_scheme_port(&parsed)
        .ok_or_else(|| "inference target requires http or https with a nonzero port".to_string())?;
    let resolved_host = parsed
        .host_str()
        .ok_or_else(|| "target URL has no authority to resolve".to_string())?;
    // host_str retains IPv6 brackets, so this is a socket-address authority for
    // both IP families and DNS names. No userinfo or path reaches the resolver.
    let resolv_target = format!("{resolved_host}:{}", port.get());
    match resolv_target.to_socket_addrs() {
        Ok(iter) => {
            let addrs: Vec<SocketAddr> = iter.collect();
            if addrs.is_empty() {
                Err(format!(
                    "target host {resolved_host} resolved to no addresses (internal-only fails closed)"
                ))
            } else {
                Ok((resolved_host.to_string(), addrs))
            }
        }
        Err(e) => Err(format!(
            "DNS resolution failed for {resolved_host}: {e} (internal-only fails CLOSED; AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL does not apply to the inference lane)"
        )),
    }
}

/// #3822 (A2) — the resolve-then-pin entry point the boot chokepoints call.
/// Under [`InferenceEgressMode::InternalOnly`] it refuses off-host plaintext
/// (A5), resolves the target (fail-closed), classifies every resolved address
/// via [`evaluate_inference_egress_resolved`], and on `Allow` returns the
/// [`PinnedTarget`] the caller pins into the reqwest client. Under the
/// name-based postures it returns `Ok(None)` on allow (no pin) or `Err` on
/// refuse, so callers thread one uniform path.
///
/// # Errors
/// The refusal [`EgressDecision`] when the target is not admitted.
pub fn admit_inference_target(
    mode: InferenceEgressMode,
    class: EgressClass,
    url: &str,
) -> std::result::Result<Option<PinnedTarget>, EgressDecision> {
    match mode {
        InferenceEgressMode::InternalOnly => {
            if let Some(refusal) = refuse_offhost_plaintext_inference_egress(class, url) {
                return Err(refusal);
            }
            let (host, addrs) =
                resolve_inference_authority(url).map_err(|reason| EgressDecision::Refuse {
                    class,
                    target: url.to_string(),
                    reason,
                })?;
            match evaluate_inference_egress_resolved(mode, class, url, &addrs) {
                EgressDecision::Allow => Ok(Some(PinnedTarget { host, addrs })),
                refusal => Err(refusal),
            }
        }
        _ => match evaluate_inference_egress(mode, class, url) {
            EgressDecision::Allow => Ok(None),
            refusal => Err(refusal),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_floor_parser_parity_8656() {
        let url = format!("http://192.0.2.1{}@localhost/v1", char::from(92));
        let parsed = reqwest::Url::parse(&url).expect("synthetic URL parses");
        assert_eq!(
            host_of(&url).as_deref(),
            parsed.host_str(),
            "#8656: floor host parity"
        );
        for mode in [
            InferenceEgressMode::Allow,
            InferenceEgressMode::LoopbackOnly,
            InferenceEgressMode::InternalOnly,
            InferenceEgressMode::Deny,
        ] {
            assert!(
                evaluate_inference_egress(mode, EgressClass::InferenceLlm, &url).is_refused(),
                "#8656: plaintext floor applies in every mode"
            );
        }
    }

    #[test]
    fn host_parser_controls_8656() {
        for url in [
            "http://localhost/v1",
            "http://127.0.0.1/v1",
            "https://[::1]/v1",
            "https://LOCALHOST/v1",
            "https://%6cocalhost/v1",
            "https://2130706433/v1",
        ] {
            let parsed = reqwest::Url::parse(url).expect("control URL parses");
            assert_eq!(
                host_of(url).as_deref(),
                parsed.host_str(),
                "#8656: canonical host"
            );
            assert!(target_is_loopback(url), "loopback control stays local");
        }
        for url in [
            "localhost",
            "https://",
            "https://[",
            "file:///v1",
            "custom:/v1",
        ] {
            assert_eq!(host_of(url), None, "#8656: malformed or absent authority");
            assert!(!target_is_loopback(url), "absent host is never local");
        }
    }

    #[test]
    fn inference_authority_parser_pin_identity_8650() {
        // TEST-02: reqwest's parser is the independent connection-host oracle.
        for url in [
            r"https://127.0.0.1\@localhost/v1",
            "https://LOCALHOST/v1",
            "https://%6cocalhost/v1",
            "https://2130706433/v1",
            "https://[::1]/v1",
            "https://user:password@localhost/v1",
        ] {
            let parsed = reqwest::Url::parse(url).expect("valid fixture URL");
            let pin = admit_inference_target(
                InferenceEgressMode::InternalOnly,
                EgressClass::InferenceLlm,
                url,
            )
            .expect("canonical loopback target must be admitted")
            .expect("internal-only admission must pin");
            assert_eq!(Some(pin.host.as_str()), parsed.host_str(), "pin key: {url}");
            assert!(!pin.addrs.is_empty(), "pin must resolve: {url}");
            assert!(
                pin.addrs.iter().all(|addr| addr.ip().is_loopback()),
                "canonical loopback addresses required: {url}",
            );
        }
    }

    #[test]
    fn inference_authority_parser_public_host_refused_8650() {
        // IP literal fixtures require no external DNS or connection.
        let url = r"https://8.8.8.8\@localhost/v1";
        assert_eq!(
            reqwest::Url::parse(url).unwrap().host_str(),
            Some("8.8.8.8")
        );
        assert!(
            admit_inference_target(
                InferenceEgressMode::InternalOnly,
                EgressClass::InferenceLlm,
                url,
            )
            .is_err(),
            "the connection parser's public host must not obtain an internal pin",
        );
    }

    #[test]
    fn inference_authority_parser_empty_port_8650() {
        for (scheme, expected_port) in [("https", 443), ("http", 80)] {
            for host in ["localhost", "127.0.0.1", "[::1]"] {
                let url = format!("{scheme}://{host}:/v1");
                let parsed = reqwest::Url::parse(&url).expect("valid empty port URL");
                assert_eq!(parsed.port_or_known_default(), Some(expected_port));
                let (_, addrs) =
                    resolve_inference_authority(&url).expect("empty port uses default");
                assert!(!addrs.is_empty(), "empty-port target must resolve: {url}");
                for addr in addrs {
                    assert_eq!(addr.port(), expected_port, "empty port: {url}");
                }
            }
        }
    }

    #[test]
    fn inference_authority_parser_zero_port_refused_8650() {
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            let url = format!("https://{host}:0/v1");
            assert!(
                resolve_inference_authority(&url).is_err(),
                "zero port: {url}"
            );
            assert!(
                admit_inference_target(
                    InferenceEgressMode::InternalOnly,
                    EgressClass::InferenceLlm,
                    &url,
                )
                .is_err(),
                "zero port must never produce a pin: {url}",
            );
        }
    }

    #[test]
    fn inference_authority_implicit_ports_8650() {
        // TEST-02: expected ports are independent of the production defaults.
        for (scheme, expected_port) in [("https", 443), ("http", 80), ("HTTPS", 443)] {
            for host in ["localhost", "127.0.0.1", "[::1]"] {
                let url = format!("{scheme}://{host}/v1");
                let (_, addrs) = resolve_inference_authority(&url).expect("resolve local target");
                assert!(!addrs.is_empty(), "{url} must resolve");
                for addr in addrs {
                    assert_eq!(addr.port(), expected_port, "wrong pinned port for {url}");
                }
            }
        }
    }

    #[test]
    fn inference_authority_explicit_ports_8650() {
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            let url = format!("https://{host}:8443/v1");
            let (_, addrs) = resolve_inference_authority(&url).expect("resolve explicit port");
            assert!(!addrs.is_empty(), "{url} must resolve");
            for addr in addrs {
                assert_eq!(addr.port(), 8443, "explicit port must survive for {url}");
            }
        }
    }

    #[test]
    fn inference_authority_rejects_unsupported_scheme_8650() {
        for url in [
            "ftp://127.0.0.1/v1",
            "ftp://[::1]:8443/v1",
            "127.0.0.1:8443",
        ] {
            assert!(
                resolve_inference_authority(url).is_err(),
                "must refuse {url}"
            );
            assert!(
                admit_inference_target(
                    InferenceEgressMode::InternalOnly,
                    EgressClass::InferenceLlm,
                    url,
                )
                .is_err(),
                "unsupported scheme must not produce a pin: {url}",
            );
        }
    }

    #[test]
    fn internal_only_resolved_classifies_every_address_3822() {
        // #3822 (5-agent vote 4d3ea1c5) — the pure resolved gate with addresses
        // INJECTED (no live DNS, no set_var). Each assertion is paired with a
        // presence control so a green does not depend on an accident.
        let c = EgressClass::InferenceLlm;
        let ev = |url: &str, addrs: &[SocketAddr]| {
            evaluate_inference_egress_resolved(InferenceEgressMode::InternalOnly, c, url, addrs)
        };
        let sa = |t: &str| -> SocketAddr { t.parse().expect("test SocketAddr") };

        // DNS-rebind: an internal-LOOKING name that resolves to a PUBLIC addr → Refuse.
        assert!(ev("https://internal.example", &[sa("8.8.8.8:443")]).is_refused());
        // presence control: the SAME name resolving to RFC1918 → Allow.
        assert_eq!(
            ev("https://internal.example", &[sa("10.1.2.3:443")]),
            EgressDecision::Allow
        );
        // CGNAT 100.64/10 → Allow.
        assert_eq!(
            ev("https://cg.example", &[sa("100.64.1.2:443")]),
            EgressDecision::Allow
        );
        // metadata literals → Refuse. `100.100.100.200` is INSIDE the CGNAT /10,
        // so this proves "metadata beats CGNAT" (the control above allowed CGNAT).
        assert!(ev("https://md.example", &[sa("169.254.169.254:443")]).is_refused());
        assert!(ev("https://md.example", &[sa("100.100.100.200:443")]).is_refused());
        // ULA → Allow; link-local → Refuse.
        assert_eq!(
            ev("https://u.example", &[sa("[fd00::1]:443")]),
            EgressDecision::Allow
        );
        assert!(ev("https://ll.example", &[sa("[fe80::1]:443")]).is_refused());
        // v4-mapped IPv6 private (`::ffff:10.0.0.1`) → Allow (normalize_ip collapses).
        assert_eq!(
            ev("https://m.example", &[sa("[::ffff:10.0.0.1]:443")]),
            EgressDecision::Allow
        );
        // mixed set: ANY address outside the internal set → Refuse.
        assert!(
            ev(
                "https://mix.example",
                &[sa("10.1.2.3:443"), sa("8.8.8.8:443")]
            )
            .is_refused()
        );
        // TLS-first (A5): plaintext http to a NON-loopback internal addr → Refuse
        // NAMING the scheme (even though 10.0.0.5 is otherwise internal).
        let http = ev("http://10.0.0.5", &[sa("10.0.0.5:80")]);
        assert!(http.is_refused());
        if let EgressDecision::Refuse { reason, .. } = http {
            assert!(
                reason.contains("http"),
                "refusal must name the plaintext scheme: {reason}"
            );
        }
        // http://127.0.0.1 → Allow (loopback http stays permitted; #3824 is v1.x).
        assert_eq!(
            ev("http://127.0.0.1", &[sa("127.0.0.1:80")]),
            EgressDecision::Allow
        );
        // empty resolve set → Refuse (fail closed).
        assert!(ev("https://empty.example", &[]).is_refused());
    }

    #[test]
    fn non_internal_modes_ignore_resolved_addresses_3822() {
        // #3822 — the resolved gate delegates Allow/LoopbackOnly/Deny to the
        // name-based SSOT and ignores `addrs` (presence control that the split
        // did not change the other postures).
        let c = EgressClass::InferenceLlm;
        let public = [SocketAddr::from(([8, 8, 8, 8], 443))];
        assert_eq!(
            evaluate_inference_egress_resolved(
                InferenceEgressMode::Allow,
                c,
                "https://api.vendor.example",
                &public
            ),
            EgressDecision::Allow
        );
        assert!(
            evaluate_inference_egress_resolved(
                InferenceEgressMode::Deny,
                c,
                "https://api.vendor.example",
                &public
            )
            .is_refused()
        );
        assert!(
            evaluate_inference_egress_resolved(
                InferenceEgressMode::LoopbackOnly,
                c,
                "https://api.vendor.example",
                &public
            )
            .is_refused()
        );
    }

    #[test]
    fn loopback_detection_covers_localhost_and_ips() {
        assert!(target_is_loopback("http://localhost:11434"));
        assert!(target_is_loopback("http://127.0.0.1:11434"));
        assert!(target_is_loopback("http://127.0.0.1:11434/api/embed"));
        assert!(target_is_loopback("http://[::1]:11434"));
        assert!(target_is_loopback("http://0.0.0.0:8080"));
        assert!(!target_is_loopback("localhost:11434")); // no HTTP authority
        // External vendors are NOT loopback.
        assert!(!target_is_loopback("https://api.openai.com/v1"));
        assert!(!target_is_loopback("https://openrouter.ai/api/v1"));
        assert!(!target_is_loopback("https://api.x.ai/v1"));
        // A 10.x private-but-not-loopback host is treated as off-host.
        assert!(!target_is_loopback("http://10.0.0.5:11434"));
        // Unparseable / empty host fails closed (non-loopback).
        assert!(!target_is_loopback(""));
    }

    #[test]
    fn allow_mode_permits_every_target() {
        for url in ["http://localhost:11434", "https://api.openai.com/v1"] {
            assert_eq!(
                evaluate_inference_egress(
                    InferenceEgressMode::Allow,
                    EgressClass::InferenceLlm,
                    url
                ),
                EgressDecision::Allow
            );
        }
    }

    #[test]
    fn deny_mode_refuses_every_target_including_loopback() {
        let d = evaluate_inference_egress(
            InferenceEgressMode::Deny,
            EgressClass::InferenceEmbedding,
            "http://localhost:11434",
        );
        assert!(d.is_refused());
        match d {
            EgressDecision::Refuse { class, reason, .. } => {
                assert_eq!(class, EgressClass::InferenceEmbedding);
                assert!(reason.contains("deny"));
            }
            EgressDecision::Allow => panic!("deny must refuse"),
        }
    }

    #[test]
    fn loopback_only_permits_local_refuses_external() {
        assert_eq!(
            evaluate_inference_egress(
                InferenceEgressMode::LoopbackOnly,
                EgressClass::InferenceLlm,
                "http://127.0.0.1:11434"
            ),
            EgressDecision::Allow
        );
        let d = evaluate_inference_egress(
            InferenceEgressMode::LoopbackOnly,
            EgressClass::InferenceLlm,
            "https://api.x.ai/v1",
        );
        assert!(d.is_refused());
        match d {
            EgressDecision::Refuse { target, reason, .. } => {
                assert_eq!(target, "https://api.x.ai/v1");
                assert!(reason.contains("loopback-only"));
                // The api key is never part of the target/reason.
                assert!(!reason.contains("api_key"));
            }
            EgressDecision::Allow => panic!("external must refuse under loopback-only"),
        }
    }

    #[test]
    fn allow_mode_refuses_offhost_plaintext_http_pins_loopback_and_https_3823() {
        // #3823 — GA defect: the `allow` Allow arm returned `Allow`
        // UNCONDITIONALLY, so a NON-LOOPBACK plaintext `http` inference endpoint
        // (a corporate-internal model host) received memory content IN CLEARTEXT
        // off the host. This is the defence-in-depth backstop for the env / CLI /
        // hot-swap base_url that bypasses config-time validation (MEASURED:
        // build_llm_client / build_embedder / reload all resolve from env and
        // route the resolved base_url through here). Loopback stays the PINNED
        // allowed-path control (the loopback-included standard is #3824, deferred
        // past v1.0.0); a plaintext OFF-HOST endpoint is refused by scheme.
        let d = evaluate_inference_egress(
            InferenceEgressMode::Allow,
            EgressClass::InferenceLlm,
            "http://gpu.internal:11434",
        );
        assert!(
            d.is_refused(),
            "a non-loopback plaintext http endpoint must be refused even under allow"
        );
        match d {
            EgressDecision::Refuse { target, reason, .. } => {
                assert_eq!(target, "http://gpu.internal:11434");
                assert!(
                    reason.contains("plaintext"),
                    "reason names the scheme: {reason}"
                );
                assert!(reason.contains("https"), "reason names the fix: {reason}");
                // The api key is never part of the target/reason.
                assert!(!reason.contains("api_key"));
            }
            EgressDecision::Allow => unreachable!("asserted refused above"),
        }
        // Encrypted off-host is permitted (https).
        assert_eq!(
            evaluate_inference_egress(
                InferenceEgressMode::Allow,
                EgressClass::InferenceLlm,
                "https://gpu.internal:11434"
            ),
            EgressDecision::Allow
        );
        // Loopback plaintext is the PINNED allowed-path control — local models
        // over http do not leave the host. Both spellings, both inference classes.
        for loopback in ["http://127.0.0.1:11434", "http://localhost:11434"] {
            assert_eq!(
                evaluate_inference_egress(
                    InferenceEgressMode::Allow,
                    EgressClass::InferenceEmbedding,
                    loopback
                ),
                EgressDecision::Allow,
                "loopback plaintext must stay permitted: {loopback}"
            );
        }
    }
}
