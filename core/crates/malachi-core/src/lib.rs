pub mod addr;
pub mod config;
pub mod dns;
pub mod engine;
mod geoip;
pub mod httputil;
pub mod inbound;
mod listeners;
pub mod monitor;
pub mod outbound;
mod probes;
pub mod profile;
pub mod relay;
pub mod rule_index;
pub mod rules;
mod ruleset;
pub mod runtime;
pub mod snapshot;
pub mod system_proxy;
pub mod tlsutil;

pub use engine::Engine;
pub use error::{Error, ErrorKind, Result};
pub use ruleset::provider_cache_name;
pub use snapshot::{CoreEvent, StateSnap};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

mod error;
mod storage;

#[cfg(test)]
mod acceptance;
