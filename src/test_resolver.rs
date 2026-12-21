//! #9367 — THE production view of a source file for every lib source pin: the
//! ONE resolver the integration-test structural gates already share
//! (#4198/#4200, `ai_memory_test_support::cfg_test_modules`), re-exported once
//! for the whole lib, never copied, so a lib pin and an integration-test pin
//! cannot disagree on what is test-only.
//!
//! It lives in its own module, not in `crate::test_support`: that file is a
//! use-target of the #8346 census, read as an allow-list of items.

pub(crate) use ai_memory_test_support::cfg_test_modules;
