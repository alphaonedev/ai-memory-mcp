// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 POSIX directory-fsync primitives and test fault-injection seam
//! lifted out of `crate::storage::snapshot_file` (#10214, #8950) so `identity`
//! (L1) and `storage` (L3) share one directory-fsync funnel with zero upward
//! `identity -> storage` edge.

use std::path::Path;

/// The directory that holds `dest` (`.` for a bare file name).
pub fn parent_dir(dest: &Path) -> &Path {
    match dest.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// #10214 — the ONE directory fsync of the product: a rename or link is
/// durable only once the directory that holds the new name is synced. Unix
/// opens the directory read-only (`O_DIRECTORY`, so a non-directory is
/// refused) and `fsync`s it. Every error is returned, `EINVAL` from a
/// filesystem that cannot sync a directory included (fail closed: a rename
/// lost to a crash is lost data). Non-unix has no directory handle to sync
/// and returns `Ok(())`, as `erasure::store::fsync_dir` does.
///
/// # Errors
/// The directory cannot be opened or its fsync fails.
pub fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let handle = crate::log_paths::open_dir_readonly(dir)?;
        fsync_dir_handle(&handle, dir)
    }
    #[cfg(not(unix))]
    {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(injected) = seam::on_step(seam::Step::DirSync, dir) {
            return Err(injected);
        }
        let _ = dir;
        Ok(())
    }
}

/// The directory `fsync(2)` itself. The test seam stands in for this one
/// syscall (the open before it is real), so an injected errno, `EINVAL`
/// included, takes exactly the path a real one takes (#10265).
#[cfg(unix)]
fn fsync_dir_handle(handle: &std::fs::File, dir: &Path) -> std::io::Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(injected) = seam::on_step(seam::Step::DirSync, dir) {
        return Err(injected);
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = dir;
    handle.sync_all()
}

/// Test-only seam (`cfg(any(test, feature = "test-support"))`, absent from
/// every non-test build): a hook a test runs at a named point of a snapshot
/// write, a `link(2)` errno to inject, and the log of every link call. All
/// three are per thread.
#[cfg(any(test, feature = "test-support"))]
pub mod seam {
    use std::cell::{Cell, RefCell};
    use std::path::{Path, PathBuf};

    /// Where the hook runs: before the writer fills the snapshot, after, and
    /// (with the STAGING name as the path) right after a successful link.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Point {
        Fill,
        Filled,
        Linked,
    }

    /// #10214 — the steps of a durable replace a test can fail: the staged
    /// file's fsync, the rename over the destination, and the fsync of the
    /// destination's directory.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Step {
        FileSync,
        Rename,
        DirSync,
    }

    pub type Hook = Box<dyn FnMut(Point, &Path)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
        static LINK_ERRNO: Cell<Option<i32>> = const { Cell::new(None) };
        static LINK_CALLS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        static STEP_ERRNO: Cell<Option<(Step, i32)>> = const { Cell::new(None) };
        static DIR_SYNCS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        static STEP_AT: Cell<Option<(Step, i32, u32)>> = const { Cell::new(None) };
    }

    /// Test-seam errno constants shared with sibling unit-test modules (#10355).
    #[cfg(unix)]
    pub const ERRNO_EIO: i32 = crate::log_paths::ERRNO_EIO;
    #[cfg(not(unix))]
    pub const ERRNO_EIO: i32 = 5;
    #[cfg(unix)]
    pub const ERRNO_ENOSPC: i32 = crate::log_paths::ERRNO_ENOSPC;
    #[cfg(not(unix))]
    pub const ERRNO_ENOSPC: i32 = 28;

    /// Fail every later `step` of this thread with `errno` (#10214).
    pub fn inject_step_errno(step: Step, errno: i32) {
        STEP_ERRNO.with(|e| e.set(Some((step, errno))));
    }

    /// Fail only the `nth` (1-based) later `step` of this thread with
    /// `errno`; every other one succeeds (#10253: a failure point inside a
    /// multi-file sequence).
    pub fn inject_step_errno_at(step: Step, errno: i32, nth: u32) {
        STEP_AT.with(|e| e.set(Some((step, errno, nth))));
    }

    /// The one-shot failure of [`inject_step_errno_at`], counted down.
    fn step_at(step: Step) -> Option<std::io::Error> {
        let (failing, errno, nth) = STEP_AT.with(Cell::get)?;
        if failing != step {
            return None;
        }
        if nth > 1 {
            STEP_AT.with(|e| e.set(Some((failing, errno, nth - 1))));
            return None;
        }
        STEP_AT.with(|e| e.set(None));
        Some(std::io::Error::from_raw_os_error(errno))
    }

    /// The directories fsynced so far on this thread (and forget them).
    pub fn take_dir_syncs() -> Vec<PathBuf> {
        DIR_SYNCS.with(|c| std::mem::take(&mut *c.borrow_mut()))
    }

    /// Record `step` at `path` and return the injected failure, if any.
    pub fn on_step(step: Step, path: &Path) -> Option<std::io::Error> {
        if step == Step::DirSync {
            DIR_SYNCS.with(|c| c.borrow_mut().push(path.to_path_buf()));
        }
        if let Some(injected) = step_at(step) {
            return Some(injected);
        }
        match STEP_ERRNO.with(Cell::get) {
            Some((failing, errno)) if failing == step => {
                Some(std::io::Error::from_raw_os_error(errno))
            }
            _ => None,
        }
    }

    /// Run `hook(point, dest)` at every [`fire`] of this thread.
    pub fn set_hook(hook: impl FnMut(Point, &Path) + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// Fail every later link call of this thread with `errno`.
    pub fn inject_link_errno(errno: Option<i32>) {
        LINK_ERRNO.with(|e| e.set(errno));
    }

    /// The destinations of the link calls so far (and forget them).
    pub fn take_link_calls() -> Vec<PathBuf> {
        LINK_CALLS.with(|c| std::mem::take(&mut *c.borrow_mut()))
    }

    /// Clear the hook, the injected errno and the call log.
    pub fn reset() {
        HOOK.with(|h| h.borrow_mut().take());
        inject_link_errno(None);
        drop(take_link_calls());
        STEP_ERRNO.with(|e| e.set(None));
        STEP_AT.with(|e| e.set(None));
        drop(take_dir_syncs());
    }

    pub fn fire(point: Point, dest: &Path) {
        let hook = HOOK.with(|h| h.borrow_mut().take());
        if let Some(mut hook) = hook {
            hook(point, dest);
            HOOK.with(|h| *h.borrow_mut() = Some(hook));
        }
    }

    pub fn on_link(dest: &Path) -> Option<std::io::Error> {
        LINK_CALLS.with(|c| c.borrow_mut().push(dest.to_path_buf()));
        LINK_ERRNO
            .with(Cell::get)
            .map(std::io::Error::from_raw_os_error)
    }
}
