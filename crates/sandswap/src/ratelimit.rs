//! Per-identity token-bucket rate limiting for egress connections/requests.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateKind {
	Tcp,
	Udp,
	Http,
}

impl RateKind {
	fn as_u8(self) -> u8 {
		match self {
			RateKind::Tcp => 0,
			RateKind::Udp => 1,
			RateKind::Http => 2,
		}
	}
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
	identity: String,
	kind: u8,
}

#[derive(Debug, Clone)]
struct Bucket {
	tokens: f64,
	last: Instant,
}

#[derive(Default)]
pub struct RateLimiter {
	buckets: Mutex<HashMap<Key, Bucket>>,
}

impl RateLimiter {
	/// Returns true when one token is consumed. `rate_per_second == None`
	/// means no limit is configured for this class.
	pub fn allow(
		&self,
		identity: &str,
		kind: RateKind,
		rate_per_second: Option<f64>,
		burst: f64,
	) -> bool {
		let Some(rate) = rate_per_second else {
			return true;
		};
		if rate <= 0.0 || burst <= 0.0 {
			return false;
		}
		let now = Instant::now();
		let mut buckets = self.buckets.lock().unwrap();
		if buckets.len() > 100_000 {
			buckets.retain(|_, bucket| now.duration_since(bucket.last).as_secs_f64() < 60.0);
		}
		let key = Key {
			identity: identity.to_string(),
			kind: kind.as_u8(),
		};
		let bucket = buckets.entry(key).or_insert(Bucket {
			tokens: burst,
			last: now,
		});
		let elapsed = now.duration_since(bucket.last).as_secs_f64();
		bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
		bucket.last = now;
		if bucket.tokens >= 1.0 {
			bucket.tokens -= 1.0;
			true
		} else {
			false
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn token_bucket_enforces_burst_then_refills() {
		let limiter = RateLimiter::default();
		assert!(limiter.allow("agent-1", RateKind::Tcp, Some(10.0), 2.0));
		assert!(limiter.allow("agent-1", RateKind::Tcp, Some(10.0), 2.0));
		assert!(!limiter.allow("agent-1", RateKind::Tcp, Some(10.0), 2.0));
		// Different identity has an independent bucket.
		assert!(limiter.allow("agent-2", RateKind::Tcp, Some(10.0), 2.0));
		// Unconfigured class is unlimited.
		assert!(limiter.allow("agent-1", RateKind::Udp, None, 1.0));
	}
}
