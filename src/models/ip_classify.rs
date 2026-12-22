// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 (`ai-memory-core`) IP-address classification predicates lifted from
//! `src/subscriptions/url_guard.rs` (`#3822` A4) so `egress` (L1) depends
//! downward on `models` (L0) instead of upward on `subscriptions` (L4).
//!
//! `src/subscriptions/url_guard.rs` re-exports all predicates via `pub(crate) use`
//! so existing callers stay byte-identical.

use std::net::{IpAddr, Ipv4Addr};

/// Normalize IPv4-mapped / IPv4-compatible IPv6 addresses (`::ffff:a.b.c.d`,
/// `::a.b.c.d`, and the well-known NAT64 prefix `64:ff9b::/96`) into their
/// IPv4 form before applying SSRF or egress checks.
#[must_use]
pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            // #6687: preserve the IPv6 meanings of :: and ::1, but classify
            // IPv4-compatible and mapped addresses by the embedded IPv4 value.
            if !v6.is_unspecified()
                && !v6.is_loopback()
                && let Some(v4) = v6.to_ipv4()
            {
                return IpAddr::V4(v4);
            }
            let segs = v6.segments();
            if segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
            {
                let v4_bits = (u32::from(segs[6]) << 16) | u32::from(segs[7]);
                return IpAddr::V4(Ipv4Addr::from(v4_bits));
            }
            IpAddr::V6(v6)
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

#[must_use]
pub(crate) fn is_loopback_normalized(ip: IpAddr) -> bool {
    normalize_ip(ip).is_loopback()
}

/// RFC1918 IPv4 private space (10/8, 172.16/12, 192.168/16) OR RFC4193 IPv6
/// ULA (fc00::/7). Input is `normalize_ip`'d.
#[must_use]
pub(crate) fn is_rfc1918_or_ula(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00, // ULA fc00::/7
    }
}

/// RFC6598 CGNAT / carrier-grade-NAT space (100.64.0.0/10). IPv4-only; input
/// is `normalize_ip`'d. #1847.
#[must_use]
pub(crate) fn is_cgnat(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0xc0) == 0x40
        }
        IpAddr::V6(_) => false,
    }
}

/// Link-local / multicast / broadcast / unspecified — addresses that are
/// never a legitimate off-host internal endpoint (the kernel routes
/// `0.0.0.0` / `[::]` to a local listener; link-local is unrouted). Input is
/// `normalize_ip`'d.
#[must_use]
pub(crate) fn is_link_local_or_special(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_multicast() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80
            // link-local fe80::/10
        }
    }
}

/// #3822 — a KNOWN cloud-metadata-service literal. NOT part of `is_private`
/// (169.254.169.254 is already link-local, fd00:ec2::254 already ULA); this
/// is a NEW predicate the internal-only egress classifier consults so a
/// metadata literal is refused even when it falls inside an otherwise-allowed
/// range — notably `100.100.100.200` (cloud provider metadata) is inside the CGNAT
/// /10, so "metadata beats CGNAT". Input is `normalize_ip`'d.
#[must_use]
pub(crate) fn is_metadata_literal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o == [169, 254, 169, 254] || o == [100, 100, 100, 200]
        }
        // fd00:ec2::254 (AWS IMDS over IPv6).
        IpAddr::V6(v6) => v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254],
    }
}
