//! Local storage, exchange and evaluation of Research Evidence Protocol records.
//! Disable the default `cli` feature to embed the library without the command line.

/// Versioned index of the technical specification and its pinned offline resources.
pub const SPECIFICATION: &[u8] = include_bytes!("../spec/protocol.json");
pub const SPECIFICATION_PATH: &str = "spec/protocol.json";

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
