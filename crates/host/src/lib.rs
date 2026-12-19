//! The policy server of the model: it stands in for Allowit's engine and server for the Zcash rail.
//!
//! The host keeps the owner-approved configuration of each wallet, evaluates the whole policy
//! source of every agent request, prepares the payment, co-signs it only after the agent's
//! signatures and its own checks, retains the signed bytes before it sends them, and reconciles
//! each payment until it settles or provably lapses. It never holds the agent's or the owner's key.
//!
//! It serves two custodies: the transparent P2SH wallet (Custody T) and, with [`zcustody`], the
//! Orchard wallet whose spend authorizing key is split 2-of-2 between agent and server (Custody Z).

pub mod api;
pub mod chainview;
pub mod engine;
pub mod evidence;
pub mod messages;
pub mod store;
pub mod swap;
pub mod zcustody;

pub use engine::{Engine, EngineConfig, Faults};
