//! Methodology and notes retrieval: ingest markdown checklists, embed them
//! locally, and hand the planner a bounded top-k slice instead of the whole
//! document.

#![forbid(unsafe_code)]

pub mod embed;
pub mod planner;
pub mod store;

pub use embed::{cosine, Embedder, HashingEmbedder};
pub use planner::MethodologyPlanner;
pub use store::{MethodologyStore, RetrievedChunk};
