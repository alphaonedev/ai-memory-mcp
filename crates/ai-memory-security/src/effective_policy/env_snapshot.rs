// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure, immutable environment snapshot captured once at boot or built in tests.

use std::collections::{BTreeMap, BTreeSet};

/// Pure, immutable environment snapshot captured once at boot or built in tests
/// without touching the process environment.
///
/// Manual `Debug` redacts all keys and values so formatting cannot disclose
/// ambient environment secrets.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EnvSnapshot {
    vars: BTreeMap<String, String>,
    non_utf8: BTreeSet<String>,
}

impl std::fmt::Debug for EnvSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvSnapshot")
            .field("var_count", &self.vars.len())
            .field("non_utf8_count", &self.non_utf8.len())
            .finish()
    }
}

impl EnvSnapshot {
    /// Capture the current process environment into an immutable snapshot.
    /// Does not mutate any environment variable.
    #[must_use]
    pub fn from_process() -> Self {
        let mut vars = BTreeMap::new();
        let mut non_utf8 = BTreeSet::new();
        for (k, v) in std::env::vars_os() {
            let Ok(key) = k.into_string() else {
                continue;
            };
            match v.into_string() {
                Ok(val) => {
                    vars.insert(key, val);
                }
                Err(_) => {
                    non_utf8.insert(key);
                }
            }
        }
        Self { vars, non_utf8 }
    }

    /// Construct a pure snapshot from explicit `(key, value)` pairs for
    /// deterministic, parallel-safe testing without touching `std::env`.
    #[must_use]
    pub fn from_pairs<I, K, V>(iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut vars = BTreeMap::new();
        for (k, v) in iter {
            vars.insert(k.into(), v.into());
        }
        Self {
            vars,
            non_utf8: BTreeSet::new(),
        }
    }

    /// Look up a UTF-8 environment value by exact key name.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(String::as_str)
    }

    /// Iterate over all captured environment variable names (both UTF-8 and
    /// non-UTF-8 keys), without ever exposing values (`#8258`).
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.vars
            .keys()
            .chain(self.non_utf8.iter())
            .map(String::as_str)
    }

    /// Returns `true` when `key` was present in the process environment with a
    /// non-UTF-8 value.
    #[must_use]
    pub fn is_non_utf8(&self, key: &str) -> bool {
        self.non_utf8.contains(key)
    }

    /// Test-only helper: mark `key` as present with a non-UTF-8 value so unit
    /// tests can exercise fail-closed non-UTF-8 gates without mutating `std::env`.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_non_utf8(mut self, key: impl Into<String>) -> Self {
        let key = key.into();
        self.vars.remove(&key);
        self.non_utf8.insert(key);
        self
    }
}
