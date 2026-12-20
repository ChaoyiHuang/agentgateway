//! Minimal standalone Sandswap egress runtime for local integration testing.
//!
//! Usage: egress-server <config.json>
//! where config.json is a `config.sandswap` JSON document (camelCase).

use agent_core::drain;
use sandswap::{RawSandswapConfig, Runtime, SandswapConfig};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
	let path = std::env::args()
		.nth(1)
		.ok_or_else(|| anyhow::anyhow!("usage: egress-server <config.json>"))?;
	let raw: RawSandswapConfig = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
	let cfg = SandswapConfig::parse(Some(raw))?;
	let runtime = Runtime::bind(cfg)?
		.ok_or_else(|| anyhow::anyhow!("config.sandswap.egress is missing or disabled"))?;
	let (_trigger, watcher) = drain::new();
	runtime.run(watcher).await
}
