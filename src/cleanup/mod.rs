//! Read-only planning and classification. No executor exists yet.

pub mod classify;
pub mod planner;
pub mod plans;

pub use classify::{CleanupAction, ProtectedSet};
pub use planner::{Plan, PlanOptions, build_plan};
pub use plans::{PlanEnvelope, allocate_plan_id, load_plan, resolve_latest_plan, save_plan};
