//! RV Triage core library.
//!
//! With collection enabled, [`run::run`] calls the collection phase before processing the
//! packaged items. Check the collection findings for partial reads even if a copy hashes cleanly.
//! The front-ends render the [`events::Event`] stream.

pub mod analyzer;
pub mod audit;
pub mod case;
pub mod casepath;
pub mod collect;
pub mod env;
pub mod events;
pub mod hash;
pub mod i18n;
pub mod input;
pub mod outputs;
pub mod report;
pub mod review;
pub mod run;
pub mod time;
pub mod trust;
pub mod update;
pub mod verify;

pub use case::CaseRole;
pub use events::Event;
pub use hash::HashAlgo;
pub use run::{RunConfig, RunSummary, run};

pub const TOOL_NAME: &str = "rv-triage";
/// Product version = version.txt (bumped by release-please). The crate versions in Cargo.toml stay fixed so a
/// release never changes Cargo.lock (CI builds with --locked).
pub const TOOL_VERSION: &str = env!("RV_VERSION");

/// This tool uses the analysis role in a shared case. RV HashInv owns evidence registration.
/// See docs/case-folder.md for the distinction between intake and analysis.
pub const CASE_ROLE: CaseRole = CaseRole::Analysis;
