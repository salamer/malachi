pub mod addr;
pub mod config;
pub mod dns;
pub mod engine;
pub mod httputil;
pub mod inbound;
mod listeners;
pub mod monitor;
pub mod outbound;
mod probes;
pub mod profile;
pub mod relay;
pub mod rules;
mod ruleset;
mod geoip;
pub mod runtime;
pub mod snapshot;
pub mod system_proxy;
pub mod tlsutil;

pub use engine::Engine;
pub use ruleset::provider_cache_name;
pub use error::{Error, ErrorKind, Result};
pub use snapshot::{CoreEvent, StateSnap};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

mod error;
