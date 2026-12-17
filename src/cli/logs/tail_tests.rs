// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Tail, follow, and poll-path structural tests for `cli::logs`.

use super::types::*;
use super::*;
use std::io::Write;

pub(super) fn make_log(dir: &Path, name: &str, contents: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, contents).unwrap();
    p
}

pub(super) fn output<'a>(stdout: &'a mut Vec<u8>, stderr: &'a mut Vec<u8>) -> CliOutput<'a> {
    CliOutput::from_std(stdout, stderr)
}

#[test]
fn logs_tail_returns_last_n_lines() {
    let dir = tempfile::tempdir().unwrap();
    let body = (1..=100)
        .map(|i| format!("line {i}"))
        .collect::<Vec<_>>()
        .join("\n");
    make_log(dir.path(), "ai-memory.log.2026-04-30", &body);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    {
        let mut out = output(&mut stdout, &mut stderr);
        let filters = Filters::default();
        let args = TailArgs {
            lines: 5,
            follow: false,
            follow_interval_ms: 50,
            max_polls: 0,
        };
        run_tail(dir.path(), &filters, &args, &mut out).unwrap();
    }
    let s = std::str::from_utf8(&stdout).unwrap();
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 5);
    assert_eq!(lines.last().unwrap(), &"line 100");
}

/// `run_tail --follow` prints lines appended after the tail pass. The
/// append happens in the `after_read` hook (a deterministic handshake: no
/// thread, no sleep), so the follow phase must pick both lines up.
#[test]
fn logs_tail_follows_appended_lines() {
    let dir = tempfile::tempdir().unwrap();
    let path = make_log(dir.path(), "ai-memory.log.2026-04-30", "first\n");
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    {
        let mut out = output(&mut stdout, &mut stderr);
        run_tail_with(
            dir.path(),
            &Filters::default(),
            &follow_args(2),
            &mut out,
            || {
                append(&path, "second\n");
                append(&path, "third\n");
            },
        )
        .unwrap();
    }
    let s = String::from_utf8(stdout).unwrap();
    assert_eq!(s, "first\nsecond\nthird\n", "got: {s:?}");
}

pub(super) fn follow_args(max_polls: u64) -> TailArgs {
    TailArgs {
        lines: 10,
        follow: true,
        follow_interval_ms: 0,
        max_polls,
    }
}

pub(super) fn append(path: &Path, text: &str) {
    let mut f = fs::OpenOptions::new().append(true).open(path).unwrap();
    write!(f, "{text}").unwrap();
}

/// Cursor on `path` at `offset` with a real open handle and inode, as
/// `run_tail` builds it after the tail pass.
pub(super) fn open_state(path: &Path, offset: u64) -> FollowState {
    let file = fs::File::open(path).unwrap();
    let id = file.metadata().ok().as_ref().and_then(file_id);
    FollowState::new(path.to_path_buf(), offset, id, file)
}

/// #7945 - a line appended after the tail pass read the file but before the
/// follow offset was captured must still be printed, exactly once.
#[test]
fn logs_tail_follow_prints_line_appended_before_baseline_7945() {
    let dir = tempfile::tempdir().unwrap();
    let path = make_log(dir.path(), "ai-memory.log.2026-04-30", "first\n");
    let filters = Filters::default();
    let (initial, offset, id, file) = tail_then_offset_with(&path, 10, &filters, true, || {
        append(&path, "second\n");
    })
    .unwrap();
    assert_eq!(initial, vec!["first".to_string()]);
    let mut state = FollowState::new(path.clone(), offset, id, file);
    let (s, _) = poll_once(dir.path(), &mut state);
    let (again, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s, "second\n", "got: {s:?}");
    assert_eq!(again, "", "no duplicate on the next poll: {again:?}");
}

/// #7949 review r1 (#7967) - the same race through `run_tail`, so a
/// baseline recomputed from `metadata().len()` in the hand-off (the
/// original #7945 bug) is caught, not just a broken seam.
#[test]
fn logs_tail_run_tail_follow_prints_line_appended_before_baseline_7967() {
    let dir = tempfile::tempdir().unwrap();
    let path = make_log(dir.path(), "ai-memory.log.2026-04-30", "first\n");
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    {
        let mut out = output(&mut stdout, &mut stderr);
        run_tail_with(
            dir.path(),
            &Filters::default(),
            &follow_args(2),
            &mut out,
            || append(&path, "second\n"),
        )
        .unwrap();
    }
    let s = String::from_utf8(stdout).unwrap();
    assert_eq!(s, "first\nsecond\n", "each line exactly once: {s:?}");
}

/// #7946 - rotation by name: a newer-named file appears; the old file's
/// remaining tail is drained first, then the new file prints from offset 0.
#[test]
fn logs_tail_follow_survives_name_rotation_7946() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log.2026-04-30", "first\n");
    let mut state = open_state(&a, 6);
    append(&a, "late-a\n");
    let (s1, _) = poll_once(dir.path(), &mut state);
    make_log(dir.path(), "ai-memory.log.2026-05-01", "new-b\n");
    let (s2, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s1, "late-a\n", "got: {s1:?}");
    assert_eq!(s2, "new-b\n", "got: {s2:?}");
}

/// #8028 - name rotation flushes the old file's unterminated final
/// fragment as a line (contract of changelog.d/7950.fixed.md), before the
/// new file's first line.
#[test]
fn logs_tail_follow_rotation_flushes_unterminated_old_fragment_8028() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log.2026-04-30", "first\n");
    let mut state = open_state(&a, 6);
    append(&a, "frag");
    let (held, _) = poll_once(dir.path(), &mut state);
    assert_eq!(
        held, "",
        "fragment held while the file is current: {held:?}"
    );
    make_log(dir.path(), "ai-memory.log.2026-05-01", "new-b\n");
    let (s, _) = poll_once(dir.path(), &mut state);
    assert_eq!(
        s, "frag\nnew-b\n",
        "fragment flushed before new file: {s:?}"
    );
}

/// #8027 - with no inode identity, a rename-and-recreate larger than the
/// read position is still seen (bytes now at the path differ from the ones
/// before the cursor), and the renamed file's late append is drained first.
#[test]
fn logs_tail_follow_detects_replace_without_inode_8027() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log.2026-04-30", "old-one\nold-two\n");
    let mut state = open_state(&a, 16);
    state.id = None;
    fs::rename(&a, dir.path().join("ai-memory.log.2026-04-30.zst")).unwrap();
    make_log(
        dir.path(),
        "ai-memory.log.2026-04-30",
        "new-one\nnew-two\nnew-three\nnew-four\n",
    );
    let (s, e) = poll_once(dir.path(), &mut state);
    assert_eq!(s, "new-one\nnew-two\nnew-three\nnew-four\n", "got: {s:?}");
    assert!(e.contains("rotated or truncated"), "note: {e:?}");
}

/// #8005 - a newer file that cannot be opened is reported once and the
/// old file keeps being followed; once readable the follower switches.
#[cfg(unix)]
#[test]
fn logs_tail_follow_survives_unreadable_newer_file_8005() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log.2026-04-30", "first\n");
    let mut state = open_state(&a, 6);
    let b = make_log(dir.path(), "ai-memory.log.2026-05-01", "new-b\n");
    fs::set_permissions(&b, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&b).is_ok() {
        return; // privileged user: the permission bits do not bite.
    }
    append(&a, "a2\n");
    let (s1, e1) = poll_once(dir.path(), &mut state);
    assert_eq!(s1, "a2\n", "old file still followed: {s1:?}");
    assert!(e1.contains("cannot open"), "reported: {e1:?}");
    append(&a, "a3\n");
    let (s2, e2) = poll_once(dir.path(), &mut state);
    assert_eq!(s2, "a3\n", "{s2:?}");
    assert_eq!(e2, "", "reported once: {e2:?}");
    fs::set_permissions(&b, fs::Permissions::from_mode(0o644)).unwrap();
    append(&a, "a4\n");
    let (s3, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s3, "a4\nnew-b\n", "drained old, switched: {s3:?}");
    assert_eq!(state.path, b);
}

/// #8062 (= #8063) - a rename-and-recreate whose new file cannot be opened
/// yet is reported once, the renamed-away file keeps being drained, and the
/// new file prints from its start exactly once when it becomes readable.
#[cfg(unix)]
#[test]
fn logs_tail_follow_resumes_after_recreated_unopenable_file_8062() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "first\n");
    let mut state = open_state(&a, 6);
    let old = dir.path().join("old.zst");
    fs::rename(&a, &old).unwrap();
    append(&old, "late-old\n");
    fs::write(&a, "new-1\nnew-2\n").unwrap();
    fs::set_permissions(&a, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&a).is_ok() {
        return; // privileged user: the permission bits do not bite.
    }
    let (s1, e1) = poll_once(dir.path(), &mut state);
    assert_eq!(s1, "late-old\n", "renamed file still drained: {s1:?}");
    assert!(e1.contains("cannot open"), "reported: {e1:?}");
    assert!(!e1.contains("following from the start"), "no false note");
    let (s2, e2) = poll_once(dir.path(), &mut state);
    assert_eq!((s2.as_str(), e2.as_str()), ("", ""), "quiet and once");
    fs::set_permissions(&a, fs::Permissions::from_mode(0o644)).unwrap();
    let (s3, e3) = poll_once(dir.path(), &mut state);
    assert_eq!(s3, "new-1\nnew-2\n", "resumed from the start: {s3:?}");
    assert!(e3.contains("rotated or truncated"), "note: {e3:?}");
    let (s4, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s4, "", "no duplicate: {s4:?}");
}

/// #8064 - `read_lines_from_handle` hands each decoded line to the sink as
/// it is read (constant memory), returns only the end offset, and stops at
/// the first sink error without reading on.
#[test]
fn read_lines_from_handle_streams_each_line_to_sink_8064() {
    let dir = tempfile::tempdir().unwrap();
    let path = make_log(dir.path(), "ai-memory.log", "l1\nl2\nl3\nl4\nfrag");
    let mut file = fs::File::open(&path).unwrap();
    let mut seen: Vec<String> = Vec::new();
    let end = read_lines_from_handle(&mut file, 0, false, &mut |line| {
        seen.push(line.to_string());
        Ok(())
    })
    .unwrap();
    assert_eq!(seen, vec!["l1", "l2", "l3", "l4"]);
    assert_eq!(end, 12, "fragment held, offset past the last newline");
    let mut calls = 0_u32;
    let err = read_lines_from_handle(&mut file, 0, false, &mut |_| {
        calls += 1;
        if calls == 2 {
            anyhow::bail!("sink closed");
        }
        Ok(())
    })
    .unwrap_err();
    assert!(format!("{err:#}").contains("sink closed"), "{err:#}");
    assert_eq!(calls, 2, "no line is read after the sink failed");
}

/// #8092 - with no inode to compare (non-unix hosts; modelled by the test
/// hook), a same-name recreate that cannot be opened yet is reported once,
/// the old lines are never reprinted, and the new file prints once readable.
#[cfg(unix)]
#[test]
fn logs_tail_follow_no_inode_recreated_unopenable_prints_once_8092() {
    use std::os::unix::fs::PermissionsExt as _;
    NO_INODE_FOR_TEST.set(true);
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "old-1\nold-2\n");
    let mut state = open_state(&a, 12);
    assert_eq!(state.id, None, "hook models a host without inodes");
    fs::rename(&a, dir.path().join("old.zst")).unwrap();
    append(&dir.path().join("old.zst"), "late-old\n");
    fs::write(&a, "n1\n").unwrap();
    fs::set_permissions(&a, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&a).is_ok() {
        return; // privileged user: the permission bits do not bite.
    }
    let (s1, e1) = poll_once(dir.path(), &mut state);
    assert_eq!(s1, "late-old\n", "old tail drained once: {s1:?}");
    assert_eq!(e1.matches("cannot open").count(), 1, "reported: {e1:?}");
    for _ in 0..4 {
        let (s, e) = poll_once(dir.path(), &mut state);
        assert_eq!((s.as_str(), e.as_str()), ("", ""), "no reprint, no repeat");
    }
    fs::set_permissions(&a, fs::Permissions::from_mode(0o644)).unwrap();
    let (s3, e3) = poll_once(dir.path(), &mut state);
    assert_eq!(s3, "n1\n", "new file once readable: {s3:?}");
    assert_eq!(
        e3.matches("rotated or truncated").count(),
        1,
        "note: {e3:?}"
    );
    let (s4, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s4, "", "no duplicate: {s4:?}");
}

/// Drop the read bit so the path cannot be opened; false when the bits do
/// not bite (privileged user).
#[cfg(unix)]
pub(super) fn make_unopenable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
    fs::File::open(path).is_err()
}

#[cfg(unix)]
pub(super) fn make_openable(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

/// #8117 - with no inode, a transient open failure on an UNCHANGED file is
/// no evidence of replacement: no rename/rotation claim, no reprint, and
/// the cursor survives the failure.
#[cfg(unix)]
#[test]
fn logs_tail_follow_no_inode_transient_open_failure_is_not_replacement_8117() {
    NO_INODE_FOR_TEST.set(true);
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "one\ntwo\n");
    let mut state = open_state(&a, 8);
    if !make_unopenable(&a) {
        return;
    }
    let (s1, e1) = poll_once(dir.path(), &mut state);
    assert_eq!(s1, "", "no reprint: {s1:?}");
    assert!(!e1.contains("renamed"), "false rename claim");
    assert!(!e1.contains("rotated"), "false rotation claim");
    assert_eq!(state.offset, 8, "cursor untouched by the failure");
    make_openable(&a);
    append(&a, "three\n");
    let (s2, e2) = poll_once(dir.path(), &mut state);
    assert_eq!(s2, "three\n", "only the new line, no reprint: {s2:?}");
    assert!(!e2.contains("rotated"), "no rotation note");
}

/// #8118 - after a transient episode on the same file, a real rename plus
/// an unreadable recreate still prints the note once and resumes when the
/// new file turns readable.
#[cfg(unix)]
#[test]
fn logs_tail_follow_no_inode_note_after_transient_episode_8118() {
    NO_INODE_FOR_TEST.set(true);
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "one\ntwo\n");
    let mut state = open_state(&a, 8);
    if !make_unopenable(&a) {
        return;
    }
    let (_, e1) = poll_once(dir.path(), &mut state);
    assert!(e1.matches("cannot open").count() <= 1, "episode 1: {e1:?}");
    make_openable(&a);
    let (s2, e2) = poll_once(dir.path(), &mut state);
    assert_eq!(
        (s2.as_str(), e2.as_str()),
        ("", ""),
        "healed: {s2:?} {e2:?}"
    );
    fs::rename(&a, dir.path().join("old.zst")).unwrap();
    fs::write(&a, "n1\n").unwrap();
    assert!(make_unopenable(&a));
    let (_, e3) = poll_once(dir.path(), &mut state);
    assert_eq!(
        e3.matches("cannot open").count(),
        1,
        "episode 2 note: {e3:?}"
    );
    let (s4, e4) = poll_once(dir.path(), &mut state);
    assert_eq!((s4.as_str(), e4.as_str()), ("", ""), "once only");
    make_openable(&a);
    let (s5, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s5, "n1\n", "resumes on the new file: {s5:?}");
}

/// #8108 - the cannot-open latch clears after a transient episode: a second
/// episode on the same file prints its own note once.
#[cfg(unix)]
#[test]
fn logs_tail_follow_no_inode_cannot_open_latch_clears_8108() {
    NO_INODE_FOR_TEST.set(true);
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "one\ntwo\n");
    let mut state = open_state(&a, 8);
    if !make_unopenable(&a) {
        return;
    }
    let (_, e1) = poll_once(dir.path(), &mut state);
    assert_eq!(e1.matches("cannot open").count(), 1, "episode 1: {e1:?}");
    let (_, e1b) = poll_once(dir.path(), &mut state);
    assert_eq!(e1b, "", "deduped within the episode");
    make_openable(&a);
    let _ = poll_once(dir.path(), &mut state);
    assert!(
        state.unreadable.is_none(),
        "latch cleared after the episode"
    );
    assert!(make_unopenable(&a));
    let (_, e2) = poll_once(dir.path(), &mut state);
    assert_eq!(e2.matches("cannot open").count(), 1, "episode 2: {e2:?}");
}

/// #8109 - exactly one open of the followed path per poll, and a
/// replacement is adopted from that same handle (printed once).
#[cfg(unix)]
#[test]
fn logs_tail_follow_no_inode_one_open_per_poll_8109() {
    NO_INODE_FOR_TEST.set(true);
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "old-1\nold-2\n");
    let mut state = open_state(&a, 12);
    OPEN_FOLLOWED_CALLS.set(0);
    let _ = poll_once(dir.path(), &mut state);
    assert_eq!(OPEN_FOLLOWED_CALLS.get(), 1, "unchanged file: one open");
    fs::rename(&a, dir.path().join("old.zst")).unwrap();
    fs::write(&a, "new-1\n").unwrap();
    OPEN_FOLLOWED_CALLS.set(0);
    let (s, e) = poll_once(dir.path(), &mut state);
    assert_eq!(OPEN_FOLLOWED_CALLS.get(), 1, "replacement: one open");
    assert_eq!(s, "new-1\n", "printed once: {s:?}");
    assert_eq!(e.matches("rotated or truncated").count(), 1, "note: {e:?}");
}

/// The production text of this file (every line outside its test
/// modules, from the ONE resolver, #9367), for the structural guards below.
pub(super) fn prod_source() -> &'static str {
    static PROD: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PROD.get_or_init(|| {
        let mut combined = crate::test_resolver::cfg_test_modules::strip_cfg_test_inline_mods(
            include_str!("../logs.rs"),
        );
        combined.push('\n');
        combined.push_str(
            &crate::test_resolver::cfg_test_modules::strip_cfg_test_inline_mods(include_str!(
                "filter.rs"
            )),
        );
        combined.push('\n');
        combined.push_str(
            &crate::test_resolver::cfg_test_modules::strip_cfg_test_inline_mods(include_str!(
                "types.rs"
            )),
        );
        combined
    })
}

/// The text of `all` from `from` up to the next `to`.
pub(super) fn between<'a>(all: &'a str, from: &str, to: &str) -> &'a str {
    let start = all.find(from).unwrap();
    let rest = &all[start..];
    &rest[..rest.find(to).unwrap_or(rest.len())]
}

/// The production half with `//` comments removed, so a guard never
/// matches prose.
pub(super) fn prod_code() -> String {
    prod_source()
        .lines()
        .map(|l| l.find("//").map_or(l, |i| &l[..i]))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The body of `fn name(` in `code`, brace-matched.
pub(super) fn fn_body(code: &str, name: &str) -> String {
    let start = code.find(&format!("fn {name}(")).unwrap();
    let rest = &code[start..];
    let open = rest.find('{').unwrap();
    let mut depth = 0usize;
    for (i, c) in rest[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return rest[..=open + i].to_string();
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced fn {name}");
}

/// The functions on the poll and switch path: none may stat or open a
/// path itself.
pub(super) const POLL_PATH_FNS: [&str; 5] = [
    "follow_poll",
    "probe_path",
    "switch_to",
    "drain_followed",
    "open_followed",
];

/// Every `metadata(` call in `body` whose receiver is not a held handle
/// (`file`, `state.file`): a path method (`path.metadata()`), a free
/// function (`fs::metadata(`, `fs::symlink_metadata(`, `metadata(`) or a
/// path predicate. Semantic over spelling: any receiver but the handle
/// fails.
pub(super) fn path_stat_calls(body: &str) -> Vec<String> {
    let mut bad = Vec::new();
    for (at, _) in body.match_indices("metadata(") {
        let before = body[..at].trim_end();
        let Some(head) = before.strip_suffix('.') else {
            bad.push(format!("free call at {at}"));
            continue;
        };
        let recv: String = head
            .trim_end()
            .chars()
            .rev()
            .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.')
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if recv.rsplit('.').next() != Some("file") {
            bad.push(format!("receiver `{recv}` at {at}"));
        }
    }
    for banned in [".exists()", ".is_dir()", ".try_exists()"] {
        if body.contains(banned) {
            bad.push(format!("path predicate {banned}"));
        }
    }
    // `.is_file()` is allowed only on the handle's `file_type()`.
    for (at, _) in body.match_indices(".is_file()") {
        if !body[..at].trim_end().ends_with("file_type()") {
            bad.push(format!("path predicate .is_file() at {at}"));
        }
    }
    bad
}

/// #8140 #8141 - the poll path takes the identity and the length from the
/// OPENED handle: no stat of a path anywhere on it, whatever the spelling.
#[test]
fn logs_tail_follow_poll_has_no_path_stat_before_open_8141() {
    let code = prod_code();
    for name in POLL_PATH_FNS {
        let bad = path_stat_calls(&fn_body(&code, name));
        assert!(bad.is_empty(), "path stat in {name}: {bad:?}");
    }
    let probe = fn_body(&code, "probe_path");
    assert!(
        !probe.contains("id: Option<u64>"),
        "probe_path must not take a pre-open identity"
    );
    // The scan itself: handle receivers pass, path receivers and free
    // calls fail (the m4 and original #8141 shapes).
    assert!(path_stat_calls("let m = state.file.metadata();").is_empty());
    assert!(path_stat_calls("file\n  .metadata()").is_empty());
    assert!(!path_stat_calls("path.metadata().ok().as_ref()").is_empty());
    assert!(!path_stat_calls("fs::metadata(&path)").is_empty());
    assert!(!path_stat_calls("std::fs::symlink_metadata(&p)").is_empty());
    assert!(!path_stat_calls("if p.is_file() {}").is_empty());
    assert!(path_stat_calls("file.metadata()?.file_type().is_file()").is_empty());
}

/// #8141 - a removed followed path is no evidence of anything: quiet poll,
/// the held handle keeps draining.
#[test]
fn logs_tail_follow_removed_path_is_quiet_8141() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "one\n");
    let mut state = open_state(&a, 4);
    fs::remove_file(&a).unwrap();
    let (s, e) = poll_once(dir.path(), &mut state);
    assert_eq!((s.as_str(), e.as_str()), ("", ""), "quiet: {s:?} {e:?}");
    assert_eq!(state.offset, 4, "cursor kept");
}

/// #8142 - the cannot-open latch has ONE writer and its field doc says
/// what it holds.
#[test]
fn logs_tail_follow_unreadable_latch_has_one_writer_8142() {
    let src = prod_source();
    assert_eq!(
        src.matches("*slot = Some(").count(),
        1,
        "one set site for the latches"
    );
    assert_eq!(
        src.matches("unreadable = Some(").count(),
        0,
        "no direct latch write outside note_cannot_open"
    );
    let doc = between(src, "struct FollowState", "unreadable: Option<PathBuf>");
    assert!(
        !doc.contains("Newer log file that could not be opened"),
        "stale field doc"
    );
}

/// #8143 - no reopen fallbacks: the followed handle is always present, so
/// neither `switch_to` nor `drain_followed` opens a path.
#[test]
fn logs_tail_follow_has_no_dead_reopen_8143() {
    let src = prod_source();
    assert!(!src.contains("opened.or_else"), "switch_to reopen");
    assert!(
        !src.contains("state.file.is_none()"),
        "drain_followed reopen"
    );
    assert!(!src.contains("Option<fs::File>"), "optional handle");
}

/// #8144 - the rotation note text lives in one named constant.
#[test]
fn logs_tail_follow_rotation_note_is_one_constant_8144() {
    let src = prod_source();
    assert_eq!(
        src.matches("was rotated or truncated; following from the start")
            .count(),
        1,
        "one literal"
    );
}

/// Opens of a path in the production half: the two one-shot reads of the
/// tail pass plus the single `open_followed`, counted over EVERY spelling
/// (`File::open`, `OpenOptions::new()...open`, `File::options()...open`,
/// `fs::OpenOptions`).
pub(super) const PROD_PATH_OPENS: usize = 3;

/// Count of path-open spellings in `code`.
pub(super) fn open_spellings(code: &str) -> usize {
    code.matches("File::open(").count() + code.matches(".open(").count()
}

/// #8145 - one open per poll: any extra raw open of a path in the
/// production half, in any spelling (invisible to the `open_followed`
/// counter), fails this.
#[test]
fn logs_tail_follow_no_raw_open_besides_open_followed_8145() {
    let code = prod_code();
    assert_eq!(open_spellings(&code), PROD_PATH_OPENS, "open sites");
    assert_eq!(open_spellings(&fn_body(&code, "open_followed")), 1);
    for name in ["follow_poll", "probe_path", "switch_to", "drain_followed"] {
        assert_eq!(open_spellings(&fn_body(&code, name)), 0, "open in {name}");
        let body = fn_body(&code, name);
        assert!(
            !body.contains("fs::read(") && !body.contains("read_to_string("),
            "whole-file read in {name}"
        );
    }
    assert_eq!(code.matches("open_followed(").count(), 3, "def + 2 uses");
    // The count sees every spelling (the m3 and original second-open
    // shapes).
    assert_eq!(open_spellings("fs::File::options().read(true).open(&p)"), 1);
    assert_eq!(
        open_spellings("fs::OpenOptions::new().read(true).open(&p)"),
        1
    );
    assert_eq!(open_spellings("let f = fs::File::open(&p)?;"), 1);
}

/// One `follow_poll` against `dir`, returning (stdout, stderr). No sleeps,
/// no threads: every test drives the poll seam directly.
pub(super) fn poll_once(dir: &Path, state: &mut FollowState) -> (String, String) {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    {
        let mut out = output(&mut stdout, &mut stderr);
        follow_poll(dir, state, &Filters::default(), &mut out).unwrap();
    }
    (
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

/// One poll on a worker thread, bounded: `None` when it did not return in
/// time (a blocking open of a FIFO).
#[cfg(unix)]
pub(super) fn bounded_poll(dir: &Path, mut state: FollowState) -> Option<(String, String)> {
    let (tx, rx) = std::sync::mpsc::channel();
    let dir = dir.to_path_buf();
    std::thread::spawn(move || {
        let _ = tx.send(poll_once(&dir, &mut state));
    });
    rx.recv_timeout(Duration::from_secs(3)).ok()
}
