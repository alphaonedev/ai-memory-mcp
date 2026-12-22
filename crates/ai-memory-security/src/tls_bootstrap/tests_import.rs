// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for first-boot local CA generation, operator import validation,
//! issuer identity verification, and SAN rendering (`#3709`).

use std::path::Path;

use anyhow::Result;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256};

use super::cert::{leaf_status, operator_material_present, parse_leaf, render_sans};
use super::import::import_operator_material;
use super::local::ensure_local_tls;
use super::types::{
    CA_COMMON_NAME, LOCAL_CA_KEY_FILE, MODE_DIR, MODE_PRIVATE, MODE_PUBLIC, NotDurableReport,
    OPERATOR_CA_CERT_FILE, Outcome, RENEWAL_WINDOW_DAYS, SERVER_CERT_FILE, SERVER_KEY_FILE,
    TLS_SUBDIR, dn, ensure_dir, leaf_subject_alt_names, now, write_private, write_public,
};

/// A test fixture write that must be written AND durable (#10214).
pub(super) fn put_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut report = NotDurableReport::new();
    write_private(path, bytes, &mut report)?;
    report.finish()
}

/// A test fixture write that must be written AND durable (#10214).
pub(super) fn put_public(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut report = NotDurableReport::new();
    write_public(path, bytes, &mut report)?;
    report.finish()
}

pub(super) fn sandbox() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir under TMPDIR")
}

#[test]
fn first_boot_generates_ca_and_leaf_with_private_modes_3709() {
    let tmp = sandbox();
    let tls = ensure_local_tls(tmp.path(), "127.0.0.1").expect("generate");
    assert_eq!(tls.outcome, Outcome::Generated);
    assert!(tls.cert_path.exists() && tls.key_path.exists() && tls.ca_cert_path.exists());
    assert!(tls.leaf_days_remaining > RENEWAL_WINDOW_DAYS);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&tls.key_path), MODE_PRIVATE);
        assert_eq!(
            mode(&tmp.path().join(TLS_SUBDIR).join(LOCAL_CA_KEY_FILE)),
            MODE_PRIVATE
        );
        assert_eq!(mode(&tmp.path().join(TLS_SUBDIR)), MODE_DIR);
    }
    let status = leaf_status(tmp.path()).unwrap();
    assert!(status.present && !status.within_renewal_window);
    for san in ["localhost", "127.0.0.1", "::1"] {
        assert!(status.subject_alt_names.iter().any(|s| s == san), "{san}");
    }
}

#[test]
fn second_boot_reuses_and_a_new_host_renews_3709() {
    let tmp = sandbox();
    let first = ensure_local_tls(tmp.path(), "127.0.0.1").unwrap();
    let again = ensure_local_tls(tmp.path(), "127.0.0.1").unwrap();
    assert_eq!(again.outcome, Outcome::Reused);
    assert_eq!(
        std::fs::read(&first.cert_path).unwrap(),
        std::fs::read(&again.cert_path).unwrap()
    );
    let renewed = ensure_local_tls(tmp.path(), "10.1.2.3").unwrap();
    assert!(
        matches!(renewed.outcome, Outcome::Renewed { .. }),
        "{:?}",
        renewed.outcome
    );
    let status = leaf_status(tmp.path()).unwrap();
    assert!(status.subject_alt_names.iter().any(|s| s == "10.1.2.3"));
    // The CA is unchanged across a leaf renewal.
    assert_eq!(
        std::fs::read(&first.ca_cert_path).unwrap(),
        std::fs::read(&renewed.ca_cert_path).unwrap()
    );
}

#[test]
fn generated_material_loads_as_a_rustls_server_config_3709() {
    let tmp = sandbox();
    let tls = ensure_local_tls(tmp.path(), "localhost").unwrap();
    let cert = std::fs::read(&tls.cert_path).unwrap();
    let key = std::fs::read(&tls.key_path).unwrap();
    let certs = crate::tls::rustls_pki_pem_iter_certs(&cert).unwrap();
    assert_eq!(certs.len(), 1);
    crate::tls::rustls_pki_pem_parse_private_key(&key).unwrap();
    // The CA is a valid reqwest root for the bundled clients.
    let ca = std::fs::read(&tls.ca_cert_path).unwrap();
    reqwest::Certificate::from_pem(&ca).unwrap();
}

// ---- #3709 item 2: operator material -------------------------------------

/// An operator PKI: a CA that is NOT the local CA, and a leaf it issued.
pub(super) struct OperatorPki {
    pub(super) ca_pem: String,
    ca_key: KeyPair,
}

impl OperatorPki {
    pub(super) fn new() -> Self {
        Self::named("Example Corp Issuing CA")
    }

    /// A CA with an arbitrary common name — including OUR local CA's
    /// name, which must not fool the discriminator (F3).
    fn named(common_name: &str) -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = dn(common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.not_before = now() - time::Duration::days(1);
        params.not_after = now() + time::Duration::days(3650);
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_pem = params.self_signed(&ca_key).unwrap().pem();
        Self { ca_pem, ca_key }
    }

    /// A leaf for `sans`, valid until `not_after`; returns (cert PEM, key PEM).
    pub(super) fn leaf(&self, sans: &[&str], not_after: time::OffsetDateTime) -> (String, String) {
        let issuer = Issuer::from_ca_cert_pem(
            &self.ca_pem,
            KeyPair::from_pem(&self.ca_key.serialize_pem()).unwrap(),
        )
        .unwrap();
        let mut params =
            CertificateParams::new(sans.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
                .unwrap();
        params.distinguished_name = dn("memory.example.test");
        params.not_before = now() - time::Duration::days(2);
        params.not_after = not_after;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }
}

pub(super) fn tls_dir_listing(key_dir: &Path) -> Vec<String> {
    let dir = key_dir.join(TLS_SUBDIR);
    if !dir.exists() {
        return Vec::new();
    }
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// P1 (presence): a valid operator pair passes every listener check,
/// lands with private modes, and reads back as operator-supplied with
/// the issuer the artefact names.
#[test]
fn issue_3709_import_installs_a_valid_operator_pair_with_private_modes() {
    let tmp = sandbox();
    let pki = OperatorPki::new();
    let (cert, key) = pki.leaf(
        &["memory.example.test", "10.9.8.7"],
        now() + time::Duration::days(200),
    );
    let report = import_operator_material(
        tmp.path(),
        cert.as_bytes(),
        key.as_bytes(),
        Some(pki.ca_pem.as_bytes()),
        Some("memory.example.test"),
    )
    .expect("a valid pair installs");
    assert_eq!(report.issuer, "Example Corp Issuing CA");
    assert_eq!(report.subject, "memory.example.test");
    assert_eq!(report.chain_len, 1);
    assert_eq!(report.host_checked.as_deref(), Some("memory.example.test"));
    assert!(report.days_remaining >= 199, "{}", report.days_remaining);
    assert_eq!(
        tls_dir_listing(tmp.path()),
        vec![
            OPERATOR_CA_CERT_FILE.to_string(),
            SERVER_KEY_FILE.to_string(),
            SERVER_CERT_FILE.to_string()
        ]
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&report.key_path), MODE_PRIVATE);
        assert_eq!(mode(&report.cert_path), MODE_PUBLIC);
        assert_eq!(mode(&tmp.path().join(TLS_SUBDIR)), MODE_DIR);
    }
    let status = leaf_status(tmp.path()).unwrap();
    assert!(status.present && status.operator_supplied);
    assert_eq!(status.issuer, "Example Corp Issuing CA");
    assert!(status.subject_alt_names.iter().any(|s| s == "10.9.8.7"));
    assert!(operator_material_present(tmp.path()).unwrap());
    // The bundled clients' root is the operator CA now.
    let parsed_ca = parse_leaf(pki.ca_pem.as_bytes()).unwrap();
    assert_eq!(parsed_ca.subject_cn, status.issuer);
}

/// P2 (absence + control): a mismatched key, an expired leaf, a leaf that
/// does not cover `--host`, and a CA that is not the issuer each REFUSE
/// naming the property, and NOTHING is written; the same leaf without
/// `--host` (the control) installs.
#[test]
fn issue_3709_import_refuses_each_bad_input_and_writes_nothing() {
    let pki = OperatorPki::new();
    let (cert, key) = pki.leaf(&["memory.example.test"], now() + time::Duration::days(200));

    // Mismatched key: a key that never signed anything in this PKI.
    let tmp = sandbox();
    let other_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .unwrap()
        .serialize_pem();
    let err = import_operator_material(
        tmp.path(),
        cert.as_bytes(),
        other_key.as_bytes(),
        None,
        None,
    )
    .expect_err("a mismatched key must be refused")
    .to_string();
    assert!(err.contains("does not match the certificate"), "{err}");
    assert!(err.contains("nothing installed"), "{err}");
    assert!(tls_dir_listing(tmp.path()).is_empty(), "{err}");

    // Expired leaf (signed by the same PKI, valid key).
    let tmp = sandbox();
    let (old_cert, old_key) = pki.leaf(&["memory.example.test"], now() - time::Duration::days(3));
    let err = import_operator_material(
        tmp.path(),
        old_cert.as_bytes(),
        old_key.as_bytes(),
        None,
        None,
    )
    .expect_err("an expired leaf must be refused")
    .to_string();
    assert!(
        err.contains("EXPIRED 3 day(s) ago") || err.contains("EXPIRED 2 day(s) ago"),
        "{err}"
    );
    assert!(
        err.contains(crate::transit_encryption::REMEDY_TLS_RENEW),
        "{err}"
    );
    assert!(tls_dir_listing(tmp.path()).is_empty());

    // Host not covered.
    let tmp = sandbox();
    let err = import_operator_material(
        tmp.path(),
        cert.as_bytes(),
        key.as_bytes(),
        None,
        Some("other.example.test"),
    )
    .expect_err("an uncovered host must be refused")
    .to_string();
    assert!(
        err.contains("does not cover host \"other.example.test\""),
        "{err}"
    );
    assert!(
        err.contains("memory.example.test"),
        "the SANs are listed: {err}"
    );
    assert!(tls_dir_listing(tmp.path()).is_empty());

    // A CA that is not the issuer.
    let tmp = sandbox();
    let stranger = OperatorPki::new();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name = dn("Some Other CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let stranger_pem = params.self_signed(&stranger.ca_key).unwrap().pem();
    let err = import_operator_material(
        tmp.path(),
        cert.as_bytes(),
        key.as_bytes(),
        Some(stranger_pem.as_bytes()),
        None,
    )
    .expect_err("a CA that did not issue the leaf must be refused")
    .to_string();
    assert!(
        err.contains("--ca (subject \"Some Other CA\") did not issue this certificate"),
        "{err}"
    );
    assert!(
        err.contains("the name or the signature does not verify"),
        "{err}"
    );
    assert!(tls_dir_listing(tmp.path()).is_empty());

    // Control: the same valid pair, no --host, no --ca — installs.
    let report = import_operator_material(tmp.path(), cert.as_bytes(), key.as_bytes(), None, None)
        .expect("the control installs");
    assert!(report.host_checked.is_none() && report.ca_cert_path.is_none());
    assert_eq!(
        tls_dir_listing(tmp.path()),
        vec![SERVER_KEY_FILE.to_string(), SERVER_CERT_FILE.to_string()]
    );
}

/// P3: the bootstrap never mints over operator material (it is the
/// certificate, on any host), and an expired operator leaf REFUSES
/// naming the fix instead of being re-issued or served.
#[test]
fn issue_3709_bootstrap_keeps_operator_material_and_refuses_it_expired() {
    let tmp = sandbox();
    let pki = OperatorPki::new();
    let (cert, key) = pki.leaf(&["memory.example.test"], now() + time::Duration::days(200));
    import_operator_material(tmp.path(), cert.as_bytes(), key.as_bytes(), None, None).unwrap();
    let before = std::fs::read(tmp.path().join(TLS_SUBDIR).join(SERVER_CERT_FILE)).unwrap();
    // A bind host the operator leaf does not cover would trigger a
    // renewal for a LOCAL leaf; operator material is left alone.
    let local = ensure_local_tls(tmp.path(), "10.1.2.3").expect("operator material serves");
    assert_eq!(local.outcome, Outcome::OperatorSupplied);
    assert_eq!(
        std::fs::read(&local.cert_path).unwrap(),
        before,
        "the operator leaf is byte-identical after the bootstrap"
    );
    assert!(
        !tmp.path().join(TLS_SUBDIR).join(LOCAL_CA_KEY_FILE).exists(),
        "no local CA was minted alongside operator material"
    );
    assert_eq!(
        tls_dir_listing(tmp.path()),
        vec![SERVER_KEY_FILE.to_string(), SERVER_CERT_FILE.to_string()]
    );

    // Expired operator material, copied in by hand (import refuses it).
    let tmp = sandbox();
    let (old_cert, old_key) = pki.leaf(&["memory.example.test"], now() - time::Duration::days(3));
    let dir = tmp.path().join(TLS_SUBDIR);
    ensure_dir(&dir).unwrap();
    put_public(&dir.join(SERVER_CERT_FILE), old_cert.as_bytes()).unwrap();
    put_private(&dir.join(SERVER_KEY_FILE), old_key.as_bytes()).unwrap();
    let err = ensure_local_tls(tmp.path(), "127.0.0.1")
        .expect_err("expired operator material must refuse")
        .to_string();
    assert!(err.contains("operator-supplied certificate"), "{err}");
    assert!(err.contains("EXPIRED"), "{err}");
    assert!(
        err.contains(crate::transit_encryption::REMEDY_TLS_RENEW),
        "{err}"
    );
    assert_eq!(
        std::fs::read(dir.join(SERVER_CERT_FILE)).unwrap(),
        old_cert.as_bytes(),
        "a refusal re-issues nothing"
    );
    // Control: a locally minted leaf on the same sandbox shape IS
    // re-issued (the existing renewal path), never refused.
    let tmp = sandbox();
    let first = ensure_local_tls(tmp.path(), "127.0.0.1").unwrap();
    let status = leaf_status(tmp.path()).unwrap();
    assert!(!status.operator_supplied);
    assert_eq!(status.issuer, CA_COMMON_NAME);
    assert_eq!(first.outcome, Outcome::Generated);
}

/// F3 (#3709 review) — "operator-supplied" is decided by the CA this
/// key directory HOLDS, never by a common-name string: an enterprise CA
/// named exactly like the local CA still yields operator-supplied
/// material (the bootstrap must not renew over it), a leaf minted by
/// ANOTHER installation's local CA is likewise not ours, and only a leaf
/// that verifies under our own local-ca.pem is locally minted.
#[test]
fn issue_3709_f3_operator_supplied_is_decided_by_our_ca_not_by_a_name() {
    // Our own installation: mint, then the leaf verifies under our CA.
    let tmp = sandbox();
    let ours = ensure_local_tls(tmp.path(), "127.0.0.1").unwrap();
    assert_eq!(ours.outcome, Outcome::Generated);
    let status = leaf_status(tmp.path()).unwrap();
    assert!(!status.operator_supplied, "our own leaf is locally minted");
    assert_eq!(status.issuer, CA_COMMON_NAME);

    // A look-alike enterprise CA carrying OUR common name.
    let lookalike = OperatorPki::named(CA_COMMON_NAME);
    let (cert, key) = lookalike.leaf(&["memory.example.test"], now() + time::Duration::days(200));
    import_operator_material(tmp.path(), cert.as_bytes(), key.as_bytes(), None, None)
        .expect("an operator pair installs beside the local CA");
    let status = leaf_status(tmp.path()).unwrap();
    assert_eq!(status.issuer, CA_COMMON_NAME, "the NAME is identical");
    assert!(
        status.operator_supplied,
        "F3: a leaf the local CA did not sign is operator-supplied whatever its issuer says"
    );
    // ...and the bootstrap keeps it (never renews over it) on any host.
    let kept = ensure_local_tls(tmp.path(), "10.9.9.9").unwrap();
    assert_eq!(kept.outcome, Outcome::OperatorSupplied);
    assert_eq!(
        std::fs::read(&kept.cert_path).unwrap(),
        cert.as_bytes(),
        "byte-identical after the bootstrap"
    );

    // A leaf minted by ANOTHER installation's local CA, copied in by hand.
    let other = sandbox();
    let theirs = ensure_local_tls(other.path(), "127.0.0.1").unwrap();
    let dir = tmp.path().join(TLS_SUBDIR);
    put_public(
        &dir.join(SERVER_CERT_FILE),
        &std::fs::read(&theirs.cert_path).unwrap(),
    )
    .unwrap();
    put_private(
        &dir.join(SERVER_KEY_FILE),
        &std::fs::read(&theirs.key_path).unwrap(),
    )
    .unwrap();
    let status = leaf_status(tmp.path()).unwrap();
    assert_eq!(status.issuer, CA_COMMON_NAME);
    assert!(
        status.operator_supplied,
        "another installation's leaf does not verify under OUR local CA"
    );
    // No local CA on disk at all: nothing can be ours.
    let bare = sandbox();
    let dir = bare.path().join(TLS_SUBDIR);
    ensure_dir(&dir).unwrap();
    put_public(
        &dir.join(SERVER_CERT_FILE),
        &std::fs::read(&ours.cert_path).unwrap(),
    )
    .unwrap();
    put_private(
        &dir.join(SERVER_KEY_FILE),
        &std::fs::read(&ours.key_path).unwrap(),
    )
    .unwrap();
    assert!(leaf_status(bare.path()).unwrap().operator_supplied);
}

/// F5 (#3709 review) — a CA bundle retained from an earlier import is
/// the bundled clients' trust root: an import WITHOUT `--ca` of a leaf
/// that bundle did not issue is REFUSED naming the file and the fix,
/// and nothing is written; a leaf the retained bundle DID issue installs
/// (the bundle stays the root); `--ca` with the new issuer replaces it.
/// `--ca` itself must have ISSUED the leaf (name + signature), not
/// merely carry the issuer's name.
#[test]
fn issue_3709_f5_a_stale_retained_ca_bundle_refuses_a_foreign_leaf() {
    let tmp = sandbox();
    let a = OperatorPki::new();
    let (cert_a, key_a) = a.leaf(&["memory.example.test"], now() + time::Duration::days(200));
    import_operator_material(
        tmp.path(),
        cert_a.as_bytes(),
        key_a.as_bytes(),
        Some(a.ca_pem.as_bytes()),
        None,
    )
    .expect("first import with its bundle");
    let bundle_path = tmp.path().join(TLS_SUBDIR).join(OPERATOR_CA_CERT_FILE);
    assert_eq!(std::fs::read(&bundle_path).unwrap(), a.ca_pem.as_bytes());
    let before = tls_dir_listing(tmp.path());
    let installed_a = std::fs::read(tmp.path().join(TLS_SUBDIR).join(SERVER_CERT_FILE)).unwrap();

    // A leaf from a DIFFERENT issuer, no --ca: refused, nothing written.
    let b = OperatorPki::named("Other Corp Issuing CA");
    let (cert_b, key_b) = b.leaf(&["memory.example.test"], now() + time::Duration::days(200));
    let err = import_operator_material(tmp.path(), cert_b.as_bytes(), key_b.as_bytes(), None, None)
        .expect_err("F5: the retained bundle did not issue this leaf")
        .to_string();
    assert!(err.contains("retained CA bundle"), "{err}");
    assert!(
        err.contains(&bundle_path.display().to_string()),
        "names the file: {err}"
    );
    assert!(
        err.contains("pass --ca <the issuing bundle> or remove that file"),
        "{err}"
    );
    assert!(err.contains("nothing installed"), "{err}");
    assert_eq!(tls_dir_listing(tmp.path()), before);
    assert_eq!(
        std::fs::read(tmp.path().join(TLS_SUBDIR).join(SERVER_CERT_FILE)).unwrap(),
        installed_a,
        "the installed leaf is untouched"
    );

    // A second leaf from the SAME issuer, no --ca: the retained bundle
    // verifies it, so it installs and the bundle stays (control).
    let (cert_a2, key_a2) = a.leaf(&["memory.example.test"], now() + time::Duration::days(300));
    let report = import_operator_material(
        tmp.path(),
        cert_a2.as_bytes(),
        key_a2.as_bytes(),
        None,
        None,
    )
    .expect("the retained bundle issued this leaf");
    assert_eq!(report.ca_cert_path.as_deref(), Some(bundle_path.as_path()));
    assert_eq!(std::fs::read(&bundle_path).unwrap(), a.ca_pem.as_bytes());

    // --ca that merely NAMES the issuer but did not sign the leaf: refused.
    let impostor = OperatorPki::named("Other Corp Issuing CA");
    let err = import_operator_material(
        tmp.path(),
        cert_b.as_bytes(),
        key_b.as_bytes(),
        Some(impostor.ca_pem.as_bytes()),
        None,
    )
    .expect_err("a --ca with the right name but the wrong key did not issue the leaf")
    .to_string();
    assert!(err.contains("did not issue this certificate"), "{err}");
    assert!(
        err.contains("the name or the signature does not verify"),
        "{err}"
    );
    assert_eq!(
        std::fs::read(&bundle_path).unwrap(),
        a.ca_pem.as_bytes(),
        "bundle untouched"
    );

    // --ca with the real new issuer: installs and REPLACES the bundle.
    let report = import_operator_material(
        tmp.path(),
        cert_b.as_bytes(),
        key_b.as_bytes(),
        Some(b.ca_pem.as_bytes()),
        None,
    )
    .expect("the issuing bundle replaces the retained one");
    assert_eq!(report.issuer, "Other Corp Issuing CA");
    assert_eq!(std::fs::read(&bundle_path).unwrap(), b.ca_pem.as_bytes());
}

/// F4 (#3709 review) — subject alternative names are foreign text from
/// the artefact; every rendering escapes them like issuer / subject.
#[test]
fn issue_3709_f4_sans_render_escaped() {
    assert_eq!(render_sans(&[]), "none");
    let rendered = render_sans(&["localhost".to_string(), "a\u{7}b".to_string()]);
    assert_eq!(rendered, "\"localhost\", \"a\\u{7}b\"");
    assert!(
        !rendered.contains('\u{7}'),
        "no control byte reaches the terminal"
    );
}

#[test]
fn wildcard_bind_is_not_a_san_3709() {
    let sans = leaf_subject_alt_names("0.0.0.0");
    assert!(!sans.iter().any(|s| s == "0.0.0.0"));
    assert!(sans.iter().any(|s| s == "localhost"));
    let sans = leaf_subject_alt_names("[::1]");
    assert!(sans.iter().any(|s| s == "::1"));
}
