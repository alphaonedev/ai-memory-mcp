// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result};

use super::{FED_PEER_FINGERPRINTS_ENV, PEER_FP_LABEL, read_pin_file_capped};

/// `#10830` (`SEC-P2-6`) — upper bound on TLS PEM cert/key file reads (1 MiB).
pub(super) const MAX_TLS_PEM_BYTES: u64 = 1024 * 1024;

/// Read a TLS PEM file capped at [`MAX_TLS_PEM_BYTES`] (`#10830` `SEC-P2-1`/`SEC-P2-6`).
/// Opens with `O_NONBLOCK`, rejects non-regular files (FIFOs/dirs/devices), and
/// zeroizes the buffer on every exit path including error/oversize returns.
pub(super) fn read_tls_pem_capped(path: &Path, what: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Read as _;
    let f = crate::open_regular_file_nonblock(path)
        .with_context(|| format!("failed to read {what} from {}", path.display()))?;
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    f.take(MAX_TLS_PEM_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {what} from {}", path.display()))?;
    if (bytes.len() as u64) > MAX_TLS_PEM_BYTES {
        anyhow::bail!(
            "{what} {} exceeds the {MAX_TLS_PEM_BYTES}-byte cap",
            path.display()
        );
    }
    Ok(bytes)
}

/// `#10830` (`STD5-P2-11`) — enforce X.509 certificate `notBefore` / `notAfter`
/// validity at `now` for fingerprint-pinned server and client certificates.
pub(super) fn verify_cert_x509_validity(
    end_entity: &rustls::pki_types::CertificateDer<'_>,
    now: rustls::pki_types::UnixTime,
) -> std::result::Result<(), rustls::Error> {
    let (remaining, cert) = x509_parser::parse_x509_certificate(end_entity.as_ref())
        .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    if !remaining.is_empty() {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }
    let now_secs = i64::try_from(now.as_secs())
        .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::Expired))?;
    let asn1_now = x509_parser::time::ASN1Time::from_timestamp(now_secs)
        .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::Expired))?;
    let validity = cert.validity();
    if !validity.is_valid_at(asn1_now) {
        if asn1_now < validity.not_before {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet,
            ));
        }
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::Expired,
        ));
    }
    Ok(())
}

/// `#10521` Phase 1 (`#1678` extension) — typed certificate pin supporting both
/// legacy SHA-256 (`sha256:<64-hex>` or bare 64-hex) and CNSA 2.0 SHA-384
/// (`sha384:<96-hex>`) DER digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertPin {
    /// 32-byte SHA-256 digest of the leaf certificate DER.
    Sha256([u8; 32]),
    /// 48-byte SHA-384 digest of the leaf certificate DER (required under `cnsa2`).
    Sha384([u8; 48]),
}

impl CertPin {
    /// True iff this pin uses SHA-384.
    #[must_use]
    pub const fn is_sha384(self) -> bool {
        matches!(self, Self::Sha384(_))
    }

    /// Compute the SHA-256 [`CertPin`] of a certificate DER slice.
    #[must_use]
    pub fn sha256_of_der(der: &[u8]) -> Self {
        use sha2::{Digest as _, Sha256};
        Self::Sha256(Sha256::digest(der).into())
    }

    /// Compute the SHA-384 [`CertPin`] of a certificate DER slice.
    #[must_use]
    pub fn sha384_of_der(der: &[u8]) -> Self {
        use sha2::{Digest as _, Sha384};
        Self::Sha384(Sha384::digest(der).into())
    }

    /// Raw digest bytes (32 for SHA-256, 48 for SHA-384).
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha256(b) => b.as_slice(),
            Self::Sha384(b) => b.as_slice(),
        }
    }

    /// Short hex prefix for error / diagnostic messages (first 6 bytes + `…`).
    #[must_use]
    pub fn hex_short(self) -> String {
        match self {
            Self::Sha256(b) => hex_short(&b),
            Self::Sha384(b) => format!("sha384:{}", hex_short_bytes(&b)),
        }
    }

    /// Full canonical hex string for audit rows and `serve --check` JSON.
    ///
    /// SHA-256 pins render as bare 64-char lowercase hex (preserving exact
    /// pre-#10521 audit/JSON format); SHA-384 pins render as `sha384:<96-hex>`.
    #[must_use]
    pub fn hex_canonical(self) -> String {
        match self {
            Self::Sha256(b) => hex::encode(b),
            Self::Sha384(b) => format!("sha384:{}", hex::encode(b)),
        }
    }
}

impl From<[u8; 32]> for CertPin {
    fn from(bytes: [u8; 32]) -> Self {
        Self::Sha256(bytes)
    }
}

/// Parse the allowlist file: one SHA-256 or SHA-384 certificate pin per line
/// (`#10521` Phase 1). Empty lines and `#` comments (including trailing inline
/// comments) are skipped.
pub async fn load_cert_pin_allowlist(path: &Path) -> Result<HashSet<CertPin>> {
    let path_owned = path.to_path_buf();
    let text = tokio::task::spawn_blocking(move || read_pin_file_capped(&path_owned))
        .await
        .context("join mTLS allowlist read")?
        .with_context(|| format!("failed to read mTLS allowlist from {}", path.display()))?;
    let mut set = HashSet::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let pin = parse_cert_pin_token(line, "mTLS allowlist", lineno + 1)?;
        set.insert(pin);
    }
    Ok(set)
}

/// Parse the allowlist file: one SHA-256 fingerprint per line, case-insensitive
/// hex with optional `:` separators. Empty lines and `#` comments are skipped.
pub async fn load_fingerprint_allowlist(path: &Path) -> Result<HashSet<[u8; 32]>> {
    let path_owned = path.to_path_buf();
    let text = tokio::task::spawn_blocking(move || read_pin_file_capped(&path_owned))
        .await
        .context("join mTLS allowlist read")?
        .with_context(|| format!("failed to read mTLS allowlist from {}", path.display()))?;
    let mut set = HashSet::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Issue #358: tolerate inline trailing comments — anything after `#`
        // on a non-comment line is dropped before the strict hex/colon
        // validation below. Safe because `#` is not a valid hex/colon char,
        // so it cannot appear in a legitimate SHA-256 fingerprint.
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let bytes = parse_fingerprint_token(line, "mTLS allowlist", lineno + 1)?;
        set.insert(bytes);
    }
    Ok(set)
}

/// Decode `expected_bytes` raw bytes from `hex_part` (allowing optional `:`
/// separators, rejecting any non-hex/non-colon char including whitespace).
fn decode_hex_pin_bytes(
    hex_part: &str,
    expected_bytes: usize,
    label: &str,
    lineno: usize,
) -> Result<Vec<u8>> {
    let expected_hex = expected_bytes * 2;
    if let Some(bad) = hex_part
        .chars()
        .find(|c| !c.is_ascii_hexdigit() && *c != ':')
    {
        anyhow::bail!(
            "{label} line {lineno}: unexpected character {bad:?} — \
             entries must be {expected_hex} hex chars with optional `:` separators"
        );
    }
    let hex_clean: String = hex_part.chars().filter(|c| *c != ':').collect();
    if hex_clean.len() != expected_hex {
        anyhow::bail!(
            "{label} line {lineno}: expected {expected_hex} hex chars (optionally with `:` separators), got {}",
            hex_clean.len()
        );
    }
    let mut bytes = Vec::with_capacity(expected_bytes);
    for i in 0..expected_bytes {
        let byte = u8::from_str_radix(&hex_clean[i * 2..i * 2 + 2], 16)
            .with_context(|| format!("{label} line {lineno}: invalid hex"))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

/// Parse one SHA-256 or SHA-384 certificate pin token (`#10521` Phase 1).
///
/// Grammar:
/// - `sha384:<96-hex>` (optional `:` separators, case-insensitive) -> [`CertPin::Sha384`]
/// - `sha256:<64-hex>` or bare `<64-hex>` (optional `:` separators) -> [`CertPin::Sha256`]
/// - Any other prefix (e.g. `sha1:`, `md5:`, `sha512:`), embedded whitespace,
///   non-hex character, or wrong length -> fail-closed `Err`.
///
/// # Errors
/// Returns an error if the prefix, character set, or digest length is invalid.
pub fn parse_cert_pin_token(token: &str, label: &str, lineno: usize) -> Result<CertPin> {
    if let Some(hex_part) = token.strip_prefix("sha384:") {
        let vec = decode_hex_pin_bytes(hex_part, 48, label, lineno)?;
        let mut bytes = [0u8; 48];
        bytes.copy_from_slice(&vec);
        return Ok(CertPin::Sha384(bytes));
    }
    let bytes = parse_fingerprint_token(token, label, lineno)?;
    Ok(CertPin::Sha256(bytes))
}

/// Parse one SHA-256 fingerprint token into 32 raw bytes. Shared by the
/// inbound mTLS client-cert allowlist parser and the outbound peer
/// server-cert pin-map parser (#1678) so the strict-hex grammar lives in
/// exactly one place. `label` is the caller's error-message prefix (e.g.
/// `"mTLS allowlist"`) so each surface keeps its own wording.
///
/// Grammar: optional leading `sha256:` marker, then 64 case-insensitive
/// hex chars with optional `:` separators. Ultrareview #338: any non-hex,
/// non-colon character — including embedded whitespace/tabs — is rejected
/// rather than silently stripped, so copy-paste artefacts fail loudly.
pub fn parse_fingerprint_token(token: &str, label: &str, lineno: usize) -> Result<[u8; 32]> {
    let hex_part = token.strip_prefix("sha256:").unwrap_or(token);
    let vec = decode_hex_pin_bytes(hex_part, 32, label, lineno)?;
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&vec);
    Ok(bytes)
}

/// Split a comment-stripped, non-empty pin-file line into EXACTLY two
/// whitespace-delimited fields, or bail with `label` / `grammar` / `lineno`
/// context. Shared by the two `<a> <b>` pin-file parsers
/// ([`load_peer_fingerprint_map`] #1678, [`load_cert_peer_binding_map`]
/// #2045) so the "exactly two fields" grammar lives in one place.
pub fn two_whitespace_fields<'a>(
    line: &'a str,
    label: &str,
    grammar: &str,
    lineno: usize,
) -> Result<(&'a str, &'a str)> {
    let mut parts = line.split_whitespace();
    let Some(first) = parts.next() else {
        anyhow::bail!("{label} line {lineno}: expected {grammar}, got empty line");
    };
    let Some(second) = parts.next() else {
        anyhow::bail!("{label} line {lineno}: expected {grammar}, got only `{first}`");
    };
    if parts.next().is_some() {
        anyhow::bail!("{label} line {lineno}: expected exactly two fields {grammar}");
    }
    Ok((first, second))
}

/// Normalise an operator-written host token into the canonical key used by
/// `FingerprintPinServerVerifier`'s map. An IP literal is round-tripped
/// through `std::net::IpAddr` (canonical form); a DNS name is lowercased.
/// MUST match `server_name_host_key` on the lookup side — the round-trip
/// is pinned by `peer_pin_host_key_round_trips`.
pub(super) fn normalize_host_key(raw: &str) -> String {
    if let Ok(ip) = raw.parse::<std::net::IpAddr>() {
        ip.to_string()
    } else {
        raw.to_ascii_lowercase()
    }
}

/// Canonical host key for a rustls `ServerName`, matching `normalize_host_key`
/// on the load side. Returns `None` for the `#[non_exhaustive]` variants we
/// don't recognise so they route to the unpinned-host disposition rather
/// than silently matching.
pub(super) fn server_name_host_key(
    server_name: &rustls::pki_types::ServerName<'_>,
) -> Option<String> {
    match server_name {
        rustls::pki_types::ServerName::DnsName(d) => Some(d.as_ref().to_ascii_lowercase()),
        rustls::pki_types::ServerName::IpAddress(ip) => {
            Some(std::net::IpAddr::from(*ip).to_string())
        }
        _ => None,
    }
}

/// Extract the canonical pin-map host key from a federation peer URL using the
/// exact same `ServerName` -> [`server_name_host_key`] conversion that
/// `FingerprintPinServerVerifier::verify_server_cert` uses at runtime (#10378).
///
/// # Errors
/// Returns an error if `raw_url` is not a valid URL, has no host, or its host
/// cannot form a `rustls::pki_types::ServerName`.
pub fn peer_url_host_key(raw_url: &str) -> Result<String> {
    let shown = crate::url_display::url_origin(raw_url);
    let url = reqwest::Url::parse(raw_url)
        .with_context(|| format!("invalid federation peer URL {shown:?}"))?;
    let host_str = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("federation peer URL has no host: {shown:?}"))?;
    // `Url::host_str()` wraps IPv6 literals in `[...]`; `ServerName::try_from`
    // expects the bare address.
    let bare = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_str);
    let server_name = rustls::pki_types::ServerName::try_from(bare.to_string())
        .map_err(|e| anyhow::anyhow!("invalid TLS server name {bare:?}: {e}"))?;
    server_name_host_key(&server_name)
        .ok_or_else(|| anyhow::anyhow!("unsupported TLS server name variant for {bare:?}"))
}

/// Parse a peer server-cert pin file: one `<host> <sha256-hex>` per line.
/// `#` comments and blank lines are skipped; inline trailing `# …` comments
/// are dropped (mirrors the allowlist parser). A host may appear on several
/// lines to pin multiple acceptable fingerprints (rotation). Fail-closed:
/// an empty result errors, because the pinning verifier rejects every
/// unpinned host and an empty map would silently break ALL federation.
///
/// #9954: this is the ONE parser for the pin file. The runtime verifier and
/// the `doctor --posture enterprise-federation` row both call it, so they
/// can never disagree. The file is opened once and every check runs on that
/// open handle (no TOCTOU): a directory, a FIFO or other non-regular file,
/// a file over [`PEER_FP_FILE_MAX_BYTES`] and non-UTF-8 bytes are refused
/// with their own reason.
pub fn load_peer_fingerprint_map(path: &Path) -> Result<PinnedFingerprints> {
    let text = read_pin_file_capped(path)?;
    let mut map: HashMap<String, HashSet<CertPin>> = HashMap::new();
    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (host, fp_token) =
            two_whitespace_fields(line, PEER_FP_LABEL, "`<host> <sha256-hex>`", lineno)?;
        let pin = parse_cert_pin_token(fp_token, PEER_FP_LABEL, lineno)?;
        map.entry(normalize_host_key(host)).or_default().insert(pin);
    }
    if map.is_empty() {
        anyhow::bail!(
            "{PEER_FP_LABEL} {} contained no entries — peer-fingerprint pinning is \
             fail-closed and would reject every peer; add `<host> <sha256-hex>` lines \
             or unset {FED_PEER_FINGERPRINTS_ENV}",
            path.display()
        );
    }
    PinnedFingerprints::try_from_pin_map(map)
}

/// A parsed, NON-EMPTY outbound peer server-cert pin set (#9954, #10521, CBC-03).
///
/// Supports both SHA-256 and SHA-384 ([`CertPin`]) pins. The field is private
/// and the only constructors refuse an empty map, so "pinning on with zero
/// pins" (which would reject every peer) cannot be represented. Both the
/// runtime verifier and the doctor row hold this type.
#[derive(Debug, Clone)]
pub struct PinnedFingerprints {
    map: HashMap<String, HashSet<CertPin>>,
}

impl PinnedFingerprints {
    /// Build from an already-parsed host map of SHA-256 pins (keys must already
    /// be normalized host keys). Refuses an empty map and a host with no pin.
    ///
    /// # Errors
    /// The map is empty, or a host maps to an empty fingerprint set.
    pub fn try_from_map(map: HashMap<String, HashSet<[u8; 32]>>) -> Result<Self> {
        let converted = map
            .into_iter()
            .map(|(h, s)| (h, s.into_iter().map(CertPin::Sha256).collect()))
            .collect();
        Self::try_from_pin_map(converted)
    }

    /// Build from an already-parsed host map of typed [`CertPin`] entries
    /// (SHA-256 and/or SHA-384). Refuses an empty map and a host with no pin.
    ///
    /// # Errors
    /// The map is empty, or a host maps to an empty pin set.
    pub fn try_from_pin_map(map: HashMap<String, HashSet<CertPin>>) -> Result<Self> {
        if map.is_empty() {
            anyhow::bail!("{PEER_FP_LABEL} pin set is empty");
        }
        if let Some(host) = map.iter().find_map(|(h, s)| s.is_empty().then_some(h)) {
            anyhow::bail!("{PEER_FP_LABEL} host `{host}` has no pinned fingerprint");
        }
        Ok(Self { map })
    }

    /// The pinned certificate digests of a normalized host key.
    #[must_use]
    pub fn get(&self, host: &str) -> Option<&HashSet<CertPin>> {
        self.map.get(host)
    }

    /// Number of distinct pinned hosts (always at least 1).
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Always `false`: the constructors refuse an empty map. Kept so
    /// existing `is_empty` callers compile unchanged.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Total pinned fingerprints across all hosts (always at least 1).
    #[must_use]
    pub fn pin_count(&self) -> usize {
        self.map.values().map(HashSet::len).sum()
    }

    /// Iterate over every normalized pinned host key (#10378).
    pub fn host_keys(&self) -> impl Iterator<Item = &str> {
        self.map.keys().map(String::as_str)
    }
}

/// Resolve the outbound peer server-cert pin map from
/// `AI_MEMORY_FED_PEER_FINGERPRINTS`. `Ok(None)` ⇒ pinning OFF (env unset
/// or empty), so callers leave the pre-#1678 client path byte-identical.
pub fn peer_fingerprint_map_from_env() -> Result<Option<PinnedFingerprints>> {
    peer_fingerprint_map_from_value(std::env::var_os(FED_PEER_FINGERPRINTS_ENV).as_deref())
}

/// The resolver behind [`peer_fingerprint_map_from_env`], given the env
/// value as read once (#9954). `None` or an exactly-empty value ⇒ pinning
/// OFF; any other value is a path used as written (no trimming). The doctor
/// row calls this with the same single read it displays.
pub fn peer_fingerprint_map_from_value(
    raw: Option<&std::ffi::OsStr>,
) -> Result<Option<PinnedFingerprints>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }
    Ok(Some(load_peer_fingerprint_map(Path::new(raw))?))
}

/// Disposition for a peer host with NO pin entry (mixed-mode rollout).
#[derive(Debug, Clone, Copy)]
pub enum UnpinnedHostPolicy {
    /// Reject the connection (fail-closed). Used on the production quorum
    /// client (`federation/peer.rs`), whose pre-pin behaviour was CA
    /// validation: once an operator opts in to pinning, every peer MUST be
    /// pinned — an unknown host is refused rather than silently downgraded.
    Reject,
    /// Accept any server cert (no downgrade). Used on the `ai-memory sync`
    /// CLI path whose pre-pin behaviour was ALREADY accept-any
    /// (`DangerousAnyServerVerifier`); pinning only STRENGTHENS pinned hosts
    /// there, so unpinned hosts keep the prior (no-worse) disposition.
    AcceptAny,
}

pub fn rustls_pki_pem_iter_certs(
    pem: &[u8],
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    use rustls::pki_types::pem::PemObject as _;
    let mut cursor = std::io::Cursor::new(pem);
    let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_reader_iter(&mut cursor)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("failed to parse TLS cert PEM")?;
    if certs.is_empty() {
        anyhow::bail!("TLS cert PEM contained no certificates");
    }
    Ok(certs)
}

pub fn rustls_pki_pem_parse_private_key(
    pem: &[u8],
) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    use rustls::pki_types::pem::PemObject as _;
    let mut cursor = std::io::Cursor::new(pem);
    let key = rustls::pki_types::PrivateKeyDer::from_pem_reader(&mut cursor)
        .context("failed to parse TLS key PEM — expected PKCS#8, RSA, or SEC1")?;
    Ok(key)
}

pub fn hex_short(fp: &[u8; 32]) -> String {
    hex_short_bytes(fp)
}

pub fn hex_short_bytes(fp: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(13);
    for b in fp.iter().take(6) {
        let _ = write!(s, "{b:02x}");
    }
    s.push('…');
    s
}

/// Constant-time membership check for a [`CertPin`] set against the leaf cert's
/// SHA-256 and SHA-384 digests (`#10521` Phase 1).
///
/// When `require_sha384` is `true` (enforced under [`super::TlsProfile::Cnsa2`]),
/// only [`CertPin::Sha384`] entries are accepted; SHA-256 pins never satisfy the
/// check (fail-closed).
pub(super) fn allowlist_pins_contains_ct(
    allowlist: &HashSet<CertPin>,
    sha256_fp: &[u8; 32],
    sha384_fp: &[u8; 48],
    require_sha384: bool,
) -> bool {
    use subtle::ConstantTimeEq as _;
    let mut found = subtle::Choice::from(0);
    for entry in allowlist {
        match entry {
            CertPin::Sha384(expected) => {
                found |= expected.ct_eq(sha384_fp);
            }
            CertPin::Sha256(expected) => {
                if !require_sha384 {
                    found |= expected.ct_eq(sha256_fp);
                }
            }
        }
    }
    bool::from(found)
}

/// v0.7.0 M1 — constant-time allowlist membership check.
///
/// `HashSet::contains` is O(1) but the SipHash probe + early-exit
/// comparison both leak timing signal: the response time of a verify
/// handshake correlates with whether the offered fingerprint hash-
/// collides with any allowlist entry (and, on collision, how many
/// bytes match). A remote attacker who can observe TLS handshake
/// timing can in principle enumerate the allowlist that way.
///
/// We walk every entry in the allowlist on every call and XOR-fold
/// each byte through `subtle::ConstantTimeEq`. The result is the
/// OR-reduction of "this entry matched" across every entry — same
/// per-call cost regardless of whether a match exists or where in
/// the iteration order it sits. `subtle` is the RustCrypto-default
/// constant-time primitive (used by ring, ed25519-dalek, etc.).
///
/// Cost is O(N · 32) bytes per handshake. With a 1000-entry
/// allowlist that's 32 KB of memory comparison — well below the
/// dozens of milliseconds of cryptographic handshake work that
/// precedes it. The timing-attack threat dominates the perf cost.
pub(super) fn allowlist_contains_ct(allowlist: &HashSet<[u8; 32]>, fp: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq as _;
    let mut found: subtle::Choice = subtle::Choice::from(0);
    for entry in allowlist {
        // `ct_eq` returns a `Choice` (0 or 1) without branching on
        // the comparison outcome — the inner XOR-fold runs the full
        // 32 bytes every call.
        found |= entry.ct_eq(fp);
    }
    bool::from(found)
}
