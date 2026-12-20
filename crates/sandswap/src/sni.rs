//! Minimal TLS ClientHello SNI parser for passthrough policy matching.

/// Result of parsing a byte prefix of a downstream TCP stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniResult {
	/// A ClientHello was parsed and carried this SNI.
	Found(String),
	/// A complete ClientHello was parsed without an SNI extension.
	NoSni,
	/// More bytes are needed before a decision can be made.
	NeedMore,
	/// The stream does not look like TLS (e.g. plaintext HTTP or raw TCP).
	NotTls,
	/// The stream started as TLS but the ClientHello was malformed.
	Malformed,
}

const MAX_CLIENT_HELLO: usize = 16 * 1024;
const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const EXT_SERVER_NAME: u16 = 0x0000;
const SNI_TYPE_HOST_NAME: u8 = 0x00;

/// Parse whatever TLS record / ClientHello prefix is available.
pub fn parse_sni(buf: &[u8]) -> SniResult {
	if buf.is_empty() {
		return SniResult::NeedMore;
	}
	if buf[0] != TLS_RECORD_HANDSHAKE {
		return SniResult::NotTls;
	}
	if buf.len() < 2 {
		return SniResult::NeedMore;
	}
	if buf[1] != 0x03 {
		return SniResult::NotTls;
	}

	// Assemble the handshake bytes from one or more TLS records.
	let mut handshake = Vec::new();
	let mut offset = 0;
	let mut need_more = false;
	while offset < buf.len() {
		if buf.len() - offset < 5 {
			need_more = true;
			break;
		}
		if buf[offset] != TLS_RECORD_HANDSHAKE {
			return SniResult::Malformed;
		}
		let record_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
		if record_len == 0 || record_len > MAX_CLIENT_HELLO {
			return SniResult::Malformed;
		}
		let record_end = offset + 5 + record_len;
		if record_end > buf.len() {
			need_more = true;
			break;
		}
		handshake.extend_from_slice(&buf[offset + 5..record_end]);
		if handshake.len() > MAX_CLIENT_HELLO {
			return SniResult::Malformed;
		}
		offset = record_end;

		// Check whether the handshake message is complete.
		if handshake.len() >= 4 {
			if handshake[0] != HANDSHAKE_CLIENT_HELLO {
				return SniResult::Malformed;
			}
			let msg_len =
				((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | (handshake[3] as usize);
			if msg_len > MAX_CLIENT_HELLO {
				return SniResult::Malformed;
			}
			if handshake.len() >= 4 + msg_len {
				return parse_client_hello_body(&handshake[4..4 + msg_len]);
			}
		}
	}
	if need_more {
		SniResult::NeedMore
	} else {
		SniResult::NeedMore
	}
}

fn parse_client_hello_body(body: &[u8]) -> SniResult {
	let mut idx = 0usize;
	// legacy_version (2) + random (32)
	if body.len() < 34 {
		return SniResult::NeedMore;
	}
	idx += 34;
	// session_id
	let Some(&session_len) = body.get(idx) else {
		return SniResult::Malformed;
	};
	idx += 1 + session_len as usize;
	if idx > body.len() {
		return SniResult::Malformed;
	}
	// cipher_suites
	if idx + 2 > body.len() {
		return SniResult::Malformed;
	}
	let cipher_len = u16::from_be_bytes([body[idx], body[idx + 1]]) as usize;
	idx += 2 + cipher_len;
	if idx > body.len() || cipher_len == 0 || cipher_len % 2 != 0 {
		return SniResult::Malformed;
	}
	// compression_methods
	let Some(&comp_len) = body.get(idx) else {
		return SniResult::Malformed;
	};
	idx += 1 + comp_len as usize;
	if idx > body.len() {
		return SniResult::Malformed;
	}
	// No extensions.
	if idx == body.len() {
		return SniResult::NoSni;
	}
	if idx + 2 > body.len() {
		return SniResult::Malformed;
	}
	let ext_total = u16::from_be_bytes([body[idx], body[idx + 1]]) as usize;
	idx += 2;
	let ext_end = match idx.checked_add(ext_total) {
		Some(end) if end <= body.len() => end,
		_ => return SniResult::Malformed,
	};
	while idx < ext_end {
		if idx + 4 > ext_end {
			return SniResult::Malformed;
		}
		let ext_type = u16::from_be_bytes([body[idx], body[idx + 1]]);
		let ext_len = u16::from_be_bytes([body[idx + 2], body[idx + 3]]) as usize;
		idx += 4;
		let Some(data_end) = idx.checked_add(ext_len) else {
			return SniResult::Malformed;
		};
		if data_end > ext_end {
			return SniResult::Malformed;
		}
		if ext_type == EXT_SERVER_NAME {
			return parse_server_name_ext(&body[idx..data_end]);
		}
		idx = data_end;
	}
	SniResult::NoSni
}

fn parse_server_name_ext(ext: &[u8]) -> SniResult {
	if ext.len() < 2 {
		return SniResult::Malformed;
	}
	let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
	if 2 + list_len > ext.len() {
		return SniResult::Malformed;
	}
	let mut idx = 2;
	let end = 2 + list_len;
	while idx < end {
		if idx + 3 > end {
			return SniResult::Malformed;
		}
		let name_type = ext[idx];
		let name_len = u16::from_be_bytes([ext[idx + 1], ext[idx + 2]]) as usize;
		idx += 3;
		let Some(name_end) = idx.checked_add(name_len) else {
			return SniResult::Malformed;
		};
		if name_end > end {
			return SniResult::Malformed;
		}
		if name_type == SNI_TYPE_HOST_NAME {
			let Ok(host) = std::str::from_utf8(&ext[idx..name_end]) else {
				return SniResult::Malformed;
			};
			let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
			if host.is_empty() || host.len() > 253 || host.bytes().any(|b| b == 0) {
				return SniResult::Malformed;
			}
			return SniResult::Found(host);
		}
		idx = name_end;
	}
	SniResult::NoSni
}

#[cfg(test)]
mod tests {
	use super::*;

	fn client_hello(sni: Option<&str>) -> Vec<u8> {
		let mut body = Vec::new();
		body.extend_from_slice(&[0x03, 0x03]); // legacy_version
		body.extend_from_slice(&[0u8; 32]); // random
		body.push(0); // session id len
		body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
		body.extend_from_slice(&[0x01, 0x00]); // compression methods
		let mut extensions = Vec::new();
		if let Some(sni) = sni {
			let name = sni.as_bytes();
			let mut entry = Vec::new();
			entry.push(SNI_TYPE_HOST_NAME);
			entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
			entry.extend_from_slice(name);
			let mut server_name = Vec::new();
			server_name.extend_from_slice(&(entry.len() as u16).to_be_bytes());
			server_name.extend_from_slice(&entry);
			extensions.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
			extensions.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
			extensions.extend_from_slice(&server_name);
		}
		body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
		body.extend_from_slice(&extensions);

		let mut handshake = Vec::new();
		handshake.push(HANDSHAKE_CLIENT_HELLO);
		handshake.extend_from_slice(&[
			((body.len() >> 16) & 0xff) as u8,
			((body.len() >> 8) & 0xff) as u8,
			(body.len() & 0xff) as u8,
		]);
		handshake.extend_from_slice(&body);

		let mut record = Vec::new();
		record.push(TLS_RECORD_HANDSHAKE);
		record.extend_from_slice(&[0x03, 0x01]);
		record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
		record.extend_from_slice(&handshake);
		record
	}

	#[test]
	fn parses_sni() {
		let hello = client_hello(Some("API.OpenAI.com"));
		assert_eq!(parse_sni(&hello), SniResult::Found("api.openai.com".into()));
	}

	#[test]
	fn parses_no_sni() {
		let hello = client_hello(None);
		assert_eq!(parse_sni(&hello), SniResult::NoSni);
	}

	#[test]
	fn detects_partial_and_non_tls() {
		let hello = client_hello(Some("example.com"));
		assert_eq!(parse_sni(&hello[..3]), SniResult::NeedMore);
		assert_eq!(parse_sni(&hello[..hello.len() - 1]), SniResult::NeedMore);
		assert_eq!(parse_sni(b"GET / HTTP/1.1\r\n"), SniResult::NotTls);
		assert_eq!(parse_sni(&[]), SniResult::NeedMore);
	}

	#[test]
	fn handles_handshake_split_across_records() {
		let hello = client_hello(Some("split.example.com"));
		// Split the handshake payload into two TLS records.
		let payload = &hello[5..];
		let mid = payload.len() / 2;
		let mut split = Vec::new();
		split.push(TLS_RECORD_HANDSHAKE);
		split.extend_from_slice(&[0x03, 0x01]);
		split.extend_from_slice(&(mid as u16).to_be_bytes());
		split.extend_from_slice(&payload[..mid]);
		split.push(TLS_RECORD_HANDSHAKE);
		split.extend_from_slice(&[0x03, 0x01]);
		split.extend_from_slice(&((payload.len() - mid) as u16).to_be_bytes());
		split.extend_from_slice(&payload[mid..]);
		assert_eq!(
			parse_sni(&split),
			SniResult::Found("split.example.com".into())
		);
	}
}
