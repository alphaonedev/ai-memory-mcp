// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `storage::row_attest::seal` (#10087, #10083 M2 / #8950).
//!
//! Kept in `*_tests.rs` so test-fixture `std::fs::write` calls are excluded
//! from the `#8950` production raw-write census.

use super::*;

#[test]
fn seal_round_trips_and_parse_is_strict_10087() {
    let mut rec = SealRecord {
        high_water: 42,
        heads: BTreeMap::new(),
    };
    rec.heads.insert("memories".to_string(), 7);
    rec.heads.insert("leases".to_string(), 3);
    assert_eq!(SealRecord::parse(&rec.render()), Ok(rec.clone()));
    for (text, why) in [
        ("", "the header line is not the seal header"),
        (SEAL_HEADER, "no high_water line"),
        (
            "ai-memory row-attest seal v1\nhigh_water 1\nhigh_water 2",
            "unexpected line \"high_water 2\"",
        ),
        (
            "ai-memory row-attest seal v1\nhigh_water 1\nhead memories 1\nhead memories 2",
            "unexpected line \"head memories 2\"",
        ),
        (
            "ai-memory row-attest seal v1\nhigh_water 1\nextra",
            "unexpected line \"extra\"",
        ),
    ] {
        assert_eq!(SealRecord::parse(text), Err(why.to_string()), "{text:?}");
    }
}

#[test]
fn merged_never_moves_back_10087() {
    let mut low = SealRecord {
        high_water: 5,
        heads: BTreeMap::new(),
    };
    low.heads.insert("memories".to_string(), 9);
    let mut high = SealRecord {
        high_water: 8,
        heads: BTreeMap::new(),
    };
    high.heads.insert("memories".to_string(), 2);
    high.heads.insert("leases".to_string(), 4);
    let m = low.merged(&high);
    assert_eq!(m.high_water, 8);
    assert_eq!(m.heads.get("memories"), Some(&9));
    assert_eq!(m.heads.get("leases"), Some(&4));
}

#[cfg(unix)]
#[test]
fn replace_and_advance_refuse_planted_symlink_8950() {
    use std::os::unix::fs::symlink;

    let dir = scratch_10193();
    let seal_dir = dir.path().join(".row-attest-seals");
    std::fs::create_dir(&seal_dir).expect("seal dir");
    set_mode_10205(&seal_dir, 0o700);
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, b"victim-untouched").expect("victim");

    let mut rec = SealRecord {
        high_water: 11,
        heads: BTreeMap::new(),
    };
    rec.heads.insert("memories".to_string(), 4);

    // 1. Symlink to existing victim at the seal path: replace must refuse
    //    with the exact #8950 symlink refusal and leave the victim intact.
    let seal_link = seal_dir.join("seal-link");
    symlink(&victim, &seal_link).expect("plant seal symlink");
    let err = replace(&seal_link, &rec).expect_err("replace must refuse symlink");
    assert!(
        format!("{err:#}").contains(crate::storage::snapshot_file::SYMLINK_REFUSAL_TAIL),
        "expected #8950 symlink refusal, got: {err:#}"
    );
    assert_eq!(
        std::fs::read(&victim).expect("read victim"),
        b"victim-untouched"
    );

    // 2. Dangling symlink at the seal path: replace must refuse and never
    //    create the symlink target.
    let dangling_target = dir.path().join("never-created.txt");
    let dangling_link = seal_dir.join("dangling-seal");
    symlink(&dangling_target, &dangling_link).expect("plant dangling symlink");
    let err = replace(&dangling_link, &rec).expect_err("replace must refuse dangling symlink");
    assert!(
        format!("{err:#}").contains(crate::storage::snapshot_file::SYMLINK_REFUSAL_TAIL),
        "expected #8950 symlink refusal, got: {err:#}"
    );
    assert!(!dangling_target.exists());

    // 3. Predictable PID sibling temp symlink (the old write_atomic attack):
    //    advance must stage in a private 0700 directory so the planted
    //    sibling symlink is ignored and the victim is untouched.
    let seal_ok = seal_dir.join("seal-target");
    let pid_trap = seal_dir.join(format!(".seal-target.{}.tmp", std::process::id()));
    symlink(&victim, &pid_trap).expect("plant pid tmp symlink");
    advance(&seal_ok, &rec).expect("advance must ignore planted pid tmp symlink");
    assert_eq!(
        std::fs::read(&victim).expect("read victim after advance"),
        b"victim-untouched"
    );
    assert_eq!(read(&seal_ok), SealState::Sealed(rec));
}

/// Writers per round of the #10193 concurrency test.
const WRITERS_10193: usize = 16;
/// Rounds of the #10193 concurrency test.
const ROUNDS_10193: i64 = 12;
/// How long a seal write is given to (wrongly) finish while another
/// holder has the seal lock.
const HELD_PROBE_10193: std::time::Duration = std::time::Duration::from_millis(400);
/// Upper bound on a seal write once the lock is free.
const FREE_BOUND_10193: std::time::Duration = std::time::Duration::from_secs(30);

/// A private (0700) scratch directory: it stands for the anchor
/// directory, which the #10205 chain check requires to be owner-only,
/// whatever the runner's umask.
fn scratch_10193() -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder
        .tempdir_in(
            std::env::var_os("TMPDIR")
                .map_or_else(|| std::path::PathBuf::from("."), std::path::PathBuf::from),
        )
        .expect("tempdir")
}

/// The lock file beside a seal: `<seal>.lock` (#10193).
fn lock_name_10193(seal: &Path) -> std::path::PathBuf {
    let mut name = seal.as_os_str().to_os_string();
    name.push(".lock");
    std::path::PathBuf::from(name)
}

/// #10193: many writers advance one seal at once, each with its own table
/// and a distinct high-water id, released together by a barrier every
/// round. After every round the seal verifies (it parses) and holds every
/// writer's mark of that round: no advance lowers or drops another's.
#[test]
fn concurrent_advances_never_lose_a_mark_10193() {
    let dir = scratch_10193();
    let seal = dir.path().join(SEAL_DIR).join("db");
    let seal = std::sync::Arc::new(seal);
    let start = std::sync::Arc::new(std::sync::Barrier::new(WRITERS_10193));
    let done = std::sync::Arc::new(std::sync::Barrier::new(WRITERS_10193));
    let lost = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let writers: Vec<_> = (0..WRITERS_10193)
        .map(|i| {
            let (seal, start, done, lost) = (
                std::sync::Arc::clone(&seal),
                std::sync::Arc::clone(&start),
                std::sync::Arc::clone(&done),
                std::sync::Arc::clone(&lost),
            );
            std::thread::spawn(move || {
                let width = i64::try_from(WRITERS_10193).expect("writers fit i64");
                let me = i64::try_from(i).expect("index fits i64");
                for round in 0..ROUNDS_10193 {
                    let mut rec = SealRecord {
                        high_water: round * width + me,
                        heads: BTreeMap::new(),
                    };
                    rec.heads.insert(format!("t{i:02}"), round);
                    start.wait();
                    let wrote = advance(&seal, &rec);
                    if done.wait().is_leader() {
                        let mut want = SealRecord {
                            high_water: round * width + width - 1,
                            heads: BTreeMap::new(),
                        };
                        for w in 0..WRITERS_10193 {
                            want.heads.insert(format!("t{w:02}"), round);
                        }
                        let got = read(&seal);
                        if got != SealState::Sealed(want.clone()) {
                            lost.lock()
                                .expect("lost list")
                                .push(format!("round {round}: {got:?}, want {want:?}"));
                        }
                    }
                    wrote.expect("an advance succeeds");
                }
            })
        })
        .collect();
    for w in writers {
        w.join().expect("writer thread");
    }
    let lost = lost.lock().expect("lost list");
    assert!(lost.is_empty(), "lost seal marks: {lost:#?}");
}

/// #10193: while another holder has the seal lock, neither `advance` nor
/// `replace` writes; each completes once the lock is released.
#[cfg(unix)]
#[test]
fn seal_writes_wait_for_the_seal_lock_10193() {
    let rows: [(&str, fn(&Path, &SealRecord) -> Result<()>); 2] =
        [("advance", advance), ("replace", replace)];
    for (name, write) in rows {
        let dir = scratch_10193();
        let seal = dir.path().join(SEAL_DIR).join("db");
        let rec = |hw: i64| SealRecord {
            high_water: hw,
            heads: BTreeMap::new(),
        };
        replace(&seal, &rec(1)).expect("first seal");
        let held = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_name_10193(&seal))
            .expect("open the lock file");
        held.lock().expect("hold the seal lock");
        let (tx, rx) = std::sync::mpsc::channel();
        let probe_seal = seal.clone();
        let writer = std::thread::spawn(move || {
            let out = write(&probe_seal, &rec(9)).map_err(|e| e.to_string());
            tx.send(out).expect("report");
        });
        assert_eq!(
            rx.recv_timeout(HELD_PROBE_10193),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout),
            "{name} wrote while the seal lock was held"
        );
        assert_eq!(read(&seal), SealState::Sealed(rec(1)), "{name}");
        drop(held);
        assert_eq!(rx.recv_timeout(FREE_BOUND_10193), Ok(Ok(())), "{name}");
        writer.join().expect("writer thread");
        assert_eq!(read(&seal), SealState::Sealed(rec(9)), "{name}");
    }
}

/// #10193: a seal lock that cannot be taken (a directory or a symlink at
/// the lock name) refuses the write with the exact reason and leaves the
/// seal as it was: never an unlocked write.
#[cfg(unix)]
#[test]
fn seal_lock_failure_refuses_the_write_10193() {
    let rows: [(&str, fn(&Path, &SealRecord) -> Result<()>); 2] =
        [("advance", advance), ("replace", replace)];
    let plants: [(&str, fn(&Path, &Path)); 2] = [
        ("directory", |lock, _| {
            std::fs::create_dir(lock).expect("plant a directory");
        }),
        ("symlink", |lock, target| {
            std::os::unix::fs::symlink(target, lock).expect("plant a symlink");
        }),
    ];
    for (name, write) in rows {
        for (plant_name, plant) in plants {
            let dir = scratch_10193();
            let seal = dir.path().join(SEAL_DIR).join("db");
            let rec = |hw: i64| SealRecord {
                high_water: hw,
                heads: BTreeMap::new(),
            };
            replace(&seal, &rec(1)).expect("first seal");
            let lock = lock_name_10193(&seal);
            let _ = std::fs::remove_file(&lock);
            plant(&lock, &dir.path().join("elsewhere"));
            let err = write(&seal, &rec(9)).expect_err("no lock, no write");
            assert_eq!(
                err.to_string(),
                format!("opening the row-attestation seal lock {}", lock.display()),
                "{name} / {plant_name}"
            );
            assert_eq!(
                read(&seal),
                SealState::Sealed(rec(1)),
                "{name} / {plant_name}"
            );
            assert!(
                !dir.path().join("elsewhere").exists(),
                "{name} / {plant_name}: the lock open followed a link"
            );
        }
    }
}

/// #10193: when the `flock` itself fails, `advance` and `replace` refuse
/// with the exact reason and leave the seal as it was.
#[test]
fn seal_flock_failure_refuses_the_write_10193() {
    let rows: [(&str, fn(&Path, &SealRecord) -> Result<()>); 2] =
        [("advance", advance), ("replace", replace)];
    for (name, write) in rows {
        let dir = scratch_10193();
        let seal = dir.path().join(SEAL_DIR).join("db");
        let rec = |hw: i64| SealRecord {
            high_water: hw,
            heads: BTreeMap::new(),
        };
        replace(&seal, &rec(1)).expect("first seal");
        REFUSE_SEAL_LOCK_FOR_TEST.with(|c| c.set(true));
        let out = write(&seal, &rec(9));
        REFUSE_SEAL_LOCK_FOR_TEST.with(|c| c.set(false));
        let err = out.expect_err("no lock, no write");
        assert_eq!(
            err.to_string(),
            format!(
                "locking the row-attestation seal lock {} exclusively",
                lock_name_10193(&seal).display()
            ),
            "{name}"
        );
        assert_eq!(read(&seal), SealState::Sealed(rec(1)), "{name}");
    }
}

/// #10193: a lock name that opens but is not a regular file (a FIFO)
/// refuses the write with the exact reason.
#[cfg(unix)]
#[test]
fn seal_lock_not_a_regular_file_refuses_the_write_10193() {
    let dir = scratch_10193();
    let seal = dir.path().join(SEAL_DIR).join("db");
    let rec = |hw: i64| SealRecord {
        high_water: hw,
        heads: BTreeMap::new(),
    };
    replace(&seal, &rec(1)).expect("first seal");
    let lock = lock_name_10193(&seal);
    std::fs::remove_file(&lock).expect("remove the lock file");
    let cstr = std::ffi::CString::new(lock.as_os_str().as_encoded_bytes()).expect("no NUL");
    // SAFETY: a valid NUL-terminated path in a scratch directory this
    // test owns (UNSAFE-01).
    #[allow(unsafe_code)]
    let rc = unsafe { libc::mkfifo(cstr.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo");
    for (name, write) in [
        ("advance", advance as fn(&Path, &SealRecord) -> Result<()>),
        ("replace", replace),
    ] {
        let err = write(&seal, &rec(9)).expect_err("no lock, no write");
        assert_eq!(
            err.to_string(),
            format!(
                "the row-attestation seal lock {} is not a regular file",
                lock.display()
            ),
            "{name}"
        );
        assert_eq!(read(&seal), SealState::Sealed(rec(1)), "{name}");
    }
}

/// A seal record with one table head (#10205, #10206).
fn rec_10205(high_water: i64, head: i64) -> SealRecord {
    let mut rec = SealRecord {
        high_water,
        heads: BTreeMap::new(),
    };
    rec.heads.insert("memories".to_string(), head);
    rec
}

/// The permission bits of `path`, following a symlink.
#[cfg(unix)]
fn mode_10205(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).expect("stat").permissions().mode() & 0o7777
}

/// Set the permission bits of `path`.
#[cfg(unix)]
fn set_mode_10205(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

/// Mode of every seal directory a seal write creates (#10205): the
/// precedent's key-directory mode.
#[cfg(unix)]
const SEAL_DIR_MODE_10205: u32 = 0o700;

/// Run `f` on a thread of its own whose umask is `mask`. `unshare
/// (CLONE_FS)` gives that thread its own umask, so no other test thread
/// sees the change.
#[cfg(target_os = "linux")]
fn under_umask_10205<T: Send + 'static>(
    mask: libc::mode_t,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    std::thread::spawn(move || {
        // SAFETY: integer-only flag; it unshares this thread's own
        // filesystem attributes (umask, cwd, root) and nothing else
        // (UNSAFE-01).
        #[allow(unsafe_code)]
        let rc = unsafe { libc::unshare(libc::CLONE_FS) };
        assert_eq!(
            rc,
            0,
            "unshare(CLONE_FS): {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: integer-only call; after the unshare it changes the
        // umask of this thread alone (UNSAFE-01).
        #[allow(unsafe_code)]
        unsafe {
            libc::umask(mask)
        };
        f()
    })
    .join()
    .expect("umask thread")
}

/// #10205: under umask 000 and under 022, the seal directory a seal
/// write creates is owner-only (0700) and the lock file 0600, as the
/// scope-store precedent demands. A plain directory created on the same
/// thread shows that the umask took effect.
#[cfg(target_os = "linux")]
#[test]
fn seal_dir_is_owner_only_under_every_umask_10205() {
    const UMASKS: [libc::mode_t; 2] = [0o000, 0o022];
    for mask in UMASKS {
        let scratch = scratch_10193();
        let anchor = scratch.path().to_path_buf();
        let seal = anchor.join(SEAL_DIR).join("db");
        let probe = anchor.join("probe");
        let (thread_seal, thread_probe) = (seal.clone(), probe.clone());
        let out = under_umask_10205(mask, move || {
            std::fs::create_dir(&thread_probe).expect("probe dir");
            advance(&thread_seal, &rec_10205(1, 1)).map_err(|e| format!("{e:#}"))
        });
        assert_eq!(out, Ok(()), "umask {mask:03o}");
        assert_eq!(
            mode_10205(&probe),
            0o777 & !u32::from(mask),
            "umask {mask:03o} took effect"
        );
        let dir = anchor.join(SEAL_DIR);
        assert_eq!(
            mode_10205(&dir),
            SEAL_DIR_MODE_10205,
            "seal dir, umask {mask:03o}"
        );
        assert_eq!(
            mode_10205(&lock_name_10193(&seal)),
            SEAL_LOCK_MODE,
            "lock, umask {mask:03o}"
        );
        assert_eq!(read(&seal), SealState::Sealed(rec_10205(1, 1)));
    }
}

/// #10205: a seal directory another user can write (group or world
/// write bit) refuses `advance` and `replace` with the exact reason, and
/// neither the seal nor the lock file is created there.
#[cfg(unix)]
#[test]
fn writable_seal_dir_refuses_the_write_10205() {
    const MODES: [u32; 4] = [0o777, 0o775, 0o770, 0o702];
    let rows: [(&str, fn(&Path, &SealRecord) -> Result<()>); 2] =
        [("advance", advance), ("replace", replace)];
    for (name, write) in rows {
        for mode in MODES {
            let scratch = scratch_10193();
            let dir = scratch.path().join(SEAL_DIR);
            std::fs::create_dir(&dir).expect("seal dir");
            set_mode_10205(&dir, mode);
            let seal = dir.join("db");
            let err = write(&seal, &rec_10205(1, 1)).expect_err("a writable seal dir");
            assert_eq!(
                err.to_string(),
                format!(
                    "securing the row-attestation seal directory {}",
                    dir.display()
                ),
                "{name} / {mode:o}"
            );
            let cause = format!("{:#}", err.root_cause());
            assert!(
                cause.starts_with(&format!(
                    "key directory {} is group- or world-writable (mode {mode:o}); refusing",
                    dir.display()
                )),
                "{name} / {mode:o}: {cause}"
            );
            assert!(!seal.exists(), "{name} / {mode:o}: a seal was written");
            assert!(
                !lock_name_10193(&seal).exists(),
                "{name} / {mode:o}: a lock file was created"
            );
            assert_eq!(
                mode_10205(&dir),
                mode,
                "{name} / {mode:o}: no silent repair"
            );
        }
    }
}

/// #10205: an owner-only seal directory under an anchor directory another
/// user can write is refused by the path-chain check, with the exact
/// reason; nothing is written.
#[cfg(unix)]
#[test]
fn writable_anchor_dir_refuses_the_write_10205() {
    let rows: [(&str, fn(&Path, &SealRecord) -> Result<()>); 2] =
        [("advance", advance), ("replace", replace)];
    for (name, write) in rows {
        let scratch = scratch_10193();
        let anchor = scratch.path().join("anchor");
        std::fs::create_dir(&anchor).expect("anchor dir");
        let dir = anchor.join(SEAL_DIR);
        std::fs::create_dir(&dir).expect("seal dir");
        set_mode_10205(&dir, SEAL_DIR_MODE_10205);
        set_mode_10205(&anchor, 0o775);
        let seal = dir.join("db");
        let lock = lock_name_10193(&seal);
        let err = write(&seal, &rec_10205(1, 1)).expect_err("a writable anchor dir");
        assert_eq!(
            err.to_string(),
            format!(
                "checking the key directories of the row-attestation seal lock {}",
                lock.display()
            ),
            "{name}"
        );
        let cause = format!("{:#}", err.root_cause());
        assert!(
            cause.starts_with(&format!(
                "key directory {} is group- or world-writable (mode 775); refusing",
                anchor.display()
            )),
            "{name}: {cause}"
        );
        assert!(!seal.exists(), "{name}: a seal was written");
        assert!(!lock.exists(), "{name}: a lock file was created");
    }
}

/// #10205: a symlink in the path chain that leads to a directory another
/// user can write (at the seal directory, or at the anchor directory) is
/// refused with the exact reason; nothing is written behind the link.
#[cfg(unix)]
#[test]
fn symlink_to_a_writable_dir_in_the_chain_refuses_the_write_10205() {
    let rows: [(&str, fn(&Path, &SealRecord) -> Result<()>); 2] =
        [("advance", advance), ("replace", replace)];
    for (name, write) in rows {
        // The seal directory is a link to a world-writable directory.
        let scratch = scratch_10193();
        let open = scratch.path().join("open");
        std::fs::create_dir(&open).expect("open dir");
        set_mode_10205(&open, 0o777);
        let dir = scratch.path().join(SEAL_DIR);
        std::os::unix::fs::symlink(&open, &dir).expect("plant the seal dir link");
        let seal = dir.join("db");
        let err = write(&seal, &rec_10205(1, 1)).expect_err("a linked writable seal dir");
        assert_eq!(
            err.to_string(),
            format!(
                "securing the row-attestation seal directory {}",
                dir.display()
            ),
            "{name} / seal dir link"
        );
        assert_eq!(
            std::fs::read_dir(&open).expect("list").count(),
            0,
            "{name} / seal dir link: nothing written behind the link"
        );

        // The anchor directory is a link to a world-writable directory
        // that holds an owner-only seal directory.
        let scratch = scratch_10193();
        let open = scratch.path().join("open");
        std::fs::create_dir(&open).expect("open dir");
        std::fs::create_dir(open.join(SEAL_DIR)).expect("seal dir");
        set_mode_10205(&open.join(SEAL_DIR), SEAL_DIR_MODE_10205);
        set_mode_10205(&open, 0o777);
        let anchor = scratch.path().join("anchor");
        std::os::unix::fs::symlink(&open, &anchor).expect("plant the anchor link");
        let seal = anchor.join(SEAL_DIR).join("db");
        let lock = lock_name_10193(&seal);
        let err = write(&seal, &rec_10205(1, 1)).expect_err("a linked writable anchor");
        assert_eq!(
            err.to_string(),
            format!(
                "checking the key directories of the row-attestation seal lock {}",
                lock.display()
            ),
            "{name} / anchor link"
        );
        assert_eq!(
            std::fs::read_dir(open.join(SEAL_DIR))
                .expect("list")
                .count(),
            0,
            "{name} / anchor link: nothing written behind the link"
        );
    }
}

/// The inode and modification time of the file at `path`.
#[cfg(unix)]
fn stamp_10206(path: &Path) -> (u64, std::time::SystemTime) {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::symlink_metadata(path).expect("stat the seal");
    (meta.ino(), meta.modified().expect("mtime"))
}

/// #10206: an advance with nothing new (an equal record, a lower one, a
/// subset of the heads) leaves the seal file as it was: the same inode
/// and the same modification time, no rewrite. A real advance still
/// writes.
#[cfg(unix)]
#[test]
fn advance_with_nothing_new_writes_nothing_10206() {
    let scratch = scratch_10193();
    let seal = scratch.path().join(SEAL_DIR).join("db");
    let mut full = rec_10205(5, 7);
    full.heads.insert("leases".to_string(), 3);
    advance(&seal, &full).expect("first seal");
    let before = stamp_10206(&seal);
    let lower = rec_10205(2, 1);
    let none = SealRecord::default();
    for (name, rec) in [("equal", &full), ("lower", &lower), ("empty", &none)] {
        advance(&seal, rec).expect("an advance with nothing new");
        assert_eq!(stamp_10206(&seal), before, "{name}: the seal was rewritten");
        assert_eq!(read(&seal), SealState::Sealed(full.clone()), "{name}");
    }
    let higher = rec_10205(9, 7);
    advance(&seal, &higher).expect("a real advance");
    assert_ne!(stamp_10206(&seal).0, before.0, "a real advance writes");
    assert_eq!(read(&seal), SealState::Sealed(full.merged(&higher)));
}

/// #10206: [`advance_reporting`] reports `Written` for a first seal and
/// for a real advance, and `Unchanged` (with the seal file untouched)
/// for an equal, a lower and an empty record.
#[cfg(unix)]
#[test]
fn advance_reports_unchanged_and_written_10206() {
    let scratch = scratch_10193();
    let seal = scratch.path().join(SEAL_DIR).join("db");
    let full = rec_10205(5, 7);
    assert_eq!(
        advance_reporting(&seal, &full).expect("first seal"),
        SealAdvance::Written
    );
    let before = stamp_10206(&seal);
    let lower = rec_10205(2, 1);
    let none = SealRecord::default();
    for (name, rec) in [("equal", &full), ("lower", &lower), ("empty", &none)] {
        assert_eq!(
            advance_reporting(&seal, rec).expect("an advance with nothing new"),
            SealAdvance::Unchanged,
            "{name}"
        );
        assert_eq!(stamp_10206(&seal), before, "{name}: the seal was rewritten");
    }
    let mut wider = full.clone();
    wider.heads.insert("leases".to_string(), 1);
    assert_eq!(
        advance_reporting(&seal, &wider).expect("a new head"),
        SealAdvance::Written
    );
    assert_ne!(stamp_10206(&seal).0, before.0, "a new head writes");
    assert_eq!(read(&seal), SealState::Sealed(wider));
}

/// #10206: an advance with nothing new still reads and compares under
/// the seal lock. While another holder has the lock it waits; the holder
/// lowers the seal (as a restore does) and releases; the advance then
/// sees the lowered seal and writes its mark, so no mark is lost.
#[cfg(unix)]
#[test]
fn advance_compares_under_the_seal_lock_10206() {
    let scratch = scratch_10193();
    let seal = scratch.path().join(SEAL_DIR).join("db");
    advance(&seal, &rec_10205(5, 5)).expect("first seal");
    let held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_name_10193(&seal))
        .expect("open the lock file");
    held.lock().expect("hold the seal lock");
    let (tx, rx) = std::sync::mpsc::channel();
    let probe_seal = seal.clone();
    let writer = std::thread::spawn(move || {
        let out = advance(&probe_seal, &rec_10205(5, 5)).map_err(|e| e.to_string());
        tx.send(out).expect("report");
    });
    assert_eq!(
        rx.recv_timeout(HELD_PROBE_10193),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout),
        "an advance with nothing new finished while the seal lock was held"
    );
    std::fs::write(&seal, rec_10205(1, 1).render()).expect("lower the seal under the lock");
    drop(held);
    assert_eq!(rx.recv_timeout(FREE_BOUND_10193), Ok(Ok(())));
    writer.join().expect("writer thread");
    assert_eq!(read(&seal), SealState::Sealed(rec_10205(5, 5)));
}

/// v1.0.0 #10266 — an advance whose directory fsync fails after the
/// rename HAS moved the seal up: the error says the seal holds the new
/// record but may not survive a crash (never "not advanced"), and the
/// seal on disk is the new record.
#[cfg(unix)]
#[test]
fn advance_dir_sync_failure_reports_the_seal_written_10266() {
    use crate::storage::snapshot_file::seam;
    let scratch = scratch_10193();
    let seal = scratch.path().join(SEAL_DIR).join("db");
    advance(&seal, &rec_10205(1, 1)).expect("first seal");
    seam::reset();
    seam::inject_step_errno_at(seam::Step::DirSync, libc::EIO, 1);
    let got = advance(&seal, &rec_10205(5, 5));
    seam::reset();
    let err = got.expect_err("a failed directory fsync is reported");
    assert_eq!(
        err.to_string(),
        format!(
            "{SEAL_WHAT} {} is written but not confirmed durable: the fsync of its \
             directory {} failed ({}), so it may not survive a crash (#10214)",
            seal.display(),
            seal.parent().expect("parent").display(),
            std::io::Error::from_raw_os_error(libc::EIO)
        )
    );
    assert_eq!(read(&seal), SealState::Sealed(rec_10205(5, 5)));
    assert_eq!(
        advance_failure_warning(&err),
        format!("row attestation seal (#10087) advanced but not confirmed durable: {err:#}")
    );
}

/// v1.0.0 #10263 — the best-effort advance warning is worded from the
/// state: one row per failing funnel step. A step before or at the
/// rename leaves the old seal and says "not advanced"; the directory
/// fsync leaves the new seal and says "advanced but not confirmed
/// durable".
#[cfg(unix)]
#[test]
fn advance_failure_warning_table_10263() {
    use crate::storage::snapshot_file::seam;
    let rows: [(seam::Step, &str, SealState); 3] = [
        (
            seam::Step::FileSync,
            "row attestation seal (#10087) not advanced: ",
            SealState::Sealed(rec_10205(1, 1)),
        ),
        (
            seam::Step::Rename,
            "row attestation seal (#10087) not advanced: ",
            SealState::Sealed(rec_10205(1, 1)),
        ),
        (
            seam::Step::DirSync,
            "row attestation seal (#10087) advanced but not confirmed durable: ",
            SealState::Sealed(rec_10205(5, 5)),
        ),
    ];
    for (step, prefix, on_disk) in rows {
        let scratch = scratch_10193();
        let seal = scratch.path().join(SEAL_DIR).join("db");
        advance(&seal, &rec_10205(1, 1)).expect("first seal");
        seam::reset();
        seam::inject_step_errno_at(step, libc::EIO, 1);
        let got = advance(&seal, &rec_10205(5, 5));
        seam::reset();
        let err = got.expect_err("an injected failure is reported");
        assert_eq!(
            advance_failure_warning(&err),
            format!("{prefix}{err:#}"),
            "row {step:?}"
        );
        assert_eq!(read(&seal), on_disk, "row {step:?}");
    }
}
