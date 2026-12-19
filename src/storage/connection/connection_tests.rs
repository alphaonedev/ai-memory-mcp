// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for [`super::connection`].

use super::*;

mod open_and_pragmas_tests;
mod txn_and_passphrase_tests;

pub(crate) use self::txn_and_passphrase_tests::open_unarmed_for_test;
