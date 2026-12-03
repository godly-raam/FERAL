//! Core types for the AI security harness: the tool trait, the structured
//! ledger, the planner/orchestrator loop and engagement configuration.
//!
//! The orchestrator never contains tool-specific logic: it only talks to
//! [`tool::SecurityTool`] implementations through the [`orchestrator::ToolRegistry`].

#![forbid(unsafe_code)]

pub mod chain;
pub mod config;
pub mod error;
pub mod ledger;
pub mod orchestrator;
pub mod planner;
pub mod scope;
pub mod skills;
pub mod tool;

pub use error::HarnessError;
