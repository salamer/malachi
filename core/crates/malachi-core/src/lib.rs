pub mod addr;
pub mod config;
pub mod dns;
pub mod engine;
pub mod httputil;
pub mod inbound;
pub mod monitor;
pub mod outbound;
pub mod relay;
pub mod rules;
pub mod runtime;
pub mod snapshot;
pub mod system_proxy;
pub mod tlsutil;

pub use engine::Engine;
pub use error::{Error, Result};
pub use snapshot::{CoreEvent, Snapshot};

pub const VERSION: &str = "0.1.0";

mod error;
