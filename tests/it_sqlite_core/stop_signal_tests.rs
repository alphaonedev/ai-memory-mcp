// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated from `crates/ai-memory-core` `stop_signal` (#10749 Wave 1) because it uses
//! `unsafe { libc::raise(signal) }` and `config::run_env_isolated_child_or_spawn`.

#[cfg(unix)]
mod unix_tests {
    use ai_memory::stop_signal::StopListener;

    /// Bound for a delivered signal to resolve the wait.
    const DELIVER_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

    /// Raise `signal` on this process once the listener is installed.
    async fn stops_on(signal: libc::c_int) {
        let mut listener = StopListener::install();
        assert!(listener.fully_installed(), "both stop signals register");
        // SAFETY: raising a signal on our own process whose handler is installed.
        unsafe {
            libc::raise(signal);
        }
        tokio::time::timeout(DELIVER_DEADLINE, listener.wait())
            .await
            .expect("an installed stop signal must resolve the wait");
    }

    #[tokio::test]
    async fn sigint_and_sigterm_resolve_the_same_wait_8193() {
        if crate::sandboxed_child::run_env_isolated_child_or_spawn(
            "stop_signal_tests::unix_tests::sigint_and_sigterm_resolve_the_same_wait_8193",
        ) {
            return;
        }
        stops_on(libc::SIGINT).await;
        stops_on(libc::SIGTERM).await;
    }
}
