//! Local storage, exchange and evaluation of Research Evidence Protocol records.
//! Disable the default `cli` feature to embed the library without the command line.

/// Versioned index of the technical specification and its pinned offline resources.
pub const SPECIFICATION: &[u8] = include_bytes!("../spec/protocol.json");
pub const SPECIFICATION_PATH: &str = "spec/protocol.json";

// Shared record vocabulary. Import operations, policy and storage explicitly
// at the call site so their dependencies stay visible.
mod prelude {
    pub(crate) use crate::{
        profile::{
            Document, Kind, Link,
            unique_json::{self, exact_enum, json_object},
        },
        wire::{Id, IdSet},
    };
    pub(crate) use anyhow::{Context, Result, bail, ensure};
    pub(crate) use serde::{Deserialize, Serialize};
    pub(crate) use serde_json::json;
    pub(crate) use std::collections::{BTreeMap, BTreeSet};
    pub(crate) type Documents = BTreeMap<Id, Document>;

    /// A failed read leaves the slot empty for a retry in the same view.
    pub(crate) fn load_once<T>(
        slot: &mut Option<T>,
        read: impl FnOnce() -> Result<T>,
    ) -> Result<&mut T> {
        Ok(match slot {
            Some(value) => value,
            None => slot.insert(read()?),
        })
    }

    /// Store successful checks only. The caller owns the map for the lifetime
    /// of the selected inventory, policy and budget.
    pub(crate) fn check_once<K: Ord, T>(
        entry: std::collections::btree_map::Entry<'_, K, T>,
        check: impl FnOnce() -> Result<T>,
    ) -> Result<&mut T> {
        use std::collections::btree_map::Entry::*;
        Ok(match entry {
            Occupied(entry) => entry.into_mut(),
            Vacant(entry) => entry.insert(check()?),
        })
    }
}

// A single set of labels for wire decoding, schema extraction and CLI or receipt output.
macro_rules! vocabulary {
    ($vis:vis enum $enum:ident, $key:literal, $list:ident; $($tag:literal => $kind:ident $fields:tt),* $(,)?) => {
        #[derive(Deserialize)]
        #[serde(tag = $key, deny_unknown_fields)]
        $vis enum $enum { $(#[serde(rename = $tag)] $kind $fields,)* }
        #[cfg(feature="cli")]
        pub(crate) const $list:&[&str]=&[$($tag,)*];
    };
    ($vis:vis enum $enum:ident, $access:vis $method:ident; $($tag:literal => $kind:ident),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        $vis enum $enum { $(#[serde(rename = $tag)] $kind,)* }

        impl $enum {
            $access fn $method(self) -> &'static str {
                match self { $(Self::$kind => $tag,)* }
            }
        }
    };
}

// Declare each typed failure, its diagnostic and its agent recovery action
// together. Library builds without the CLI keep only the original error type.
macro_rules! failures {
    ($(#[$attr:meta])* $vis:vis enum $name:ident {
        $(#[failure($action:ident, $message:literal)]
          $(#[serde($($option:tt)*)])?
          $case:ident $({$($fields:tt)*})?),+ $(,)?
    }) => {
        $(#[$attr])*
        $vis enum $name {
            $(#[error($message)]
              $(#[serde($($option)*)])?
              $case $({$($fields)*})?),+
        }

        #[cfg(feature = "cli")]
        impl $name {
            pub(crate) fn next_action(&self) -> $crate::cli::NextAction {
                match self { $(Self::$case { .. } => $crate::cli::NextAction::$action),+ }
            }
        }
    };
}

#[cfg(feature = "cli")]
pub mod cli;
pub mod comparison;
#[cfg(feature = "cli")]
pub mod conformance;
pub mod evaluation;
pub mod execution;
pub mod investigation;
pub mod kit;
pub mod payload;
pub mod profile;
pub mod projection;
pub mod review;
pub mod science;
pub mod specification;
pub mod store;
pub mod wire;

#[cfg(all(test, repository_tests))]
extern crate self as naome_protocol;
#[cfg(all(test, repository_tests))]
#[path = "../tests/support/measurement.rs"]
mod test_support;
