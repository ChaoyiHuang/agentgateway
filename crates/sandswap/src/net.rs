//! Linux transparent-socket helpers and small stream utilities.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use anyhow::{Context, anyhow};

#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};

// Linux socket option / cmsg constants not exposed by all libc versions.
#[cfg(target_os = "linux")]
const IP_TRANSPARENT: libc::c_int = 19;
#[cfg(target_os = "linux")]
const IPV6_TRANSPARENT: libc::c_int = 75;
#[cfg(target_os = "linux")]
const IPV6_RECVORIGDSTADDR: libc::c_int = 74;
#[cfg(target_os = "linux")]
const IPV6_ORIGDSTADDR: libc::c_int = 74;

/// Create a non-blocking IPv6 TCP listening socket with `IPV6_TRANSPARENT`
/// set, used as the TPROXY target listener.
pub fn create_transparent_tcp_listener(port: u16) -> anyhow::Result<std::net::TcpListener> {
	#[cfg(target_os = "linux")]
	{
		use socket2::{Domain, Protocol, Socket, Type};
		let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))
			.context("create TCPv6 socket")?;
		socket.set_only_v6(true).context("set IPV6_V6ONLY")?;
		socket.set_reuse_address(true).context("set SO_REUSEADDR")?;
		setsockopt_int(socket.as_raw_fd(), libc::IPPROTO_IPV6, IPV6_TRANSPARENT, 1)
			.context("set IPV6_TRANSPARENT")?;
		socket
			.bind(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port).into())
			.context("bind TCPv6 transparent listener")?;
		socket.listen(4096).context("listen TCPv6 listener")?;
		socket.set_nonblocking(true).context("set nonblocking")?;
		let listener = unsafe { std::net::TcpListener::from_raw_fd(socket.into_raw_fd()) };
		Ok(listener)
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = port;
		anyhow::bail!("transparent TCP listeners require Linux")
	}
}

/// Create a non-blocking IPv6 UDP socket with `IPV6_TRANSPARENT` and
/// `IPV6_RECVORIGDSTADDR` set, used as the TPROXY UDP listener.
pub fn create_transparent_udp_listener(port: u16) -> anyhow::Result<std::net::UdpSocket> {
	#[cfg(target_os = "linux")]
	{
		use socket2::{Domain, Protocol, Socket, Type};
		let socket =
			Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).context("create UDPv6 socket")?;
		socket.set_only_v6(true).context("set IPV6_V6ONLY")?;
		socket.set_reuse_address(true).context("set SO_REUSEADDR")?;
		setsockopt_int(socket.as_raw_fd(), libc::IPPROTO_IPV6, IPV6_TRANSPARENT, 1)
			.context("set IPV6_TRANSPARENT")?;
		setsockopt_int(
			socket.as_raw_fd(),
			libc::IPPROTO_IPV6,
			IPV6_RECVORIGDSTADDR,
			1,
		)
		.context("set IPV6_RECVORIGDSTADDR")?;
		socket
			.bind(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port).into())
			.context("bind UDPv6 transparent listener")?;
		socket.set_nonblocking(true).context("set nonblocking")?;
		let socket = unsafe { std::net::UdpSocket::from_raw_fd(socket.into_raw_fd()) };
		Ok(socket)
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = port;
		anyhow::bail!("transparent UDP listeners require Linux")
	}
}

/// Create a UDP socket bound to `dst` (a non-local address) with transparent
/// socket options enabled, so datagrams sent from it carry `dst` as source.
/// Used to relay upstream replies back to the sandbox with the original
/// destination address as source.
pub fn create_transparent_udp_reply_socket(dst: SocketAddr) -> anyhow::Result<std::net::UdpSocket> {
	#[cfg(target_os = "linux")]
	{
		use socket2::{Domain, Protocol, Socket, Type};
		let (domain, level, opt) = match dst {
			SocketAddr::V4(_) => (Domain::IPV4, libc::IPPROTO_IP, IP_TRANSPARENT),
			SocketAddr::V6(_) => (Domain::IPV6, libc::IPPROTO_IPV6, IPV6_TRANSPARENT),
		};
		let socket =
			Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).context("create reply UDP socket")?;
		if matches!(dst, SocketAddr::V6(_)) {
			socket.set_only_v6(true).context("set IPV6_V6ONLY")?;
		}
		socket.set_reuse_address(true).context("set SO_REUSEADDR")?;
		let _ = setsockopt_int(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEPORT, 1);
		setsockopt_int(socket.as_raw_fd(), level, opt, 1).context("set transparent socket option")?;
		socket.bind(&dst.into()).context("bind reply UDP socket")?;
		socket.set_nonblocking(true).context("set nonblocking")?;
		let socket = unsafe { std::net::UdpSocket::from_raw_fd(socket.into_raw_fd()) };
		Ok(socket)
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = dst;
		anyhow::bail!("transparent UDP sockets require Linux")
	}
}

#[cfg(target_os = "linux")]
fn setsockopt_int(
	fd: RawFd,
	level: libc::c_int,
	opt: libc::c_int,
	value: libc::c_int,
) -> io::Result<()> {
	let val = value;
	let ret = unsafe {
		libc::setsockopt(
			fd,
			level,
			opt,
			&val as *const _ as *const libc::c_void,
			std::mem::size_of_val(&val) as libc::socklen_t,
		)
	};
	if ret == 0 {
		Ok(())
	} else {
		Err(io::Error::last_os_error())
	}
}

/// One datagram received on the transparent UDP listener.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
pub struct ReceivedUdp {
	pub len: usize,
	pub src: SocketAddr,
	pub dst: Option<SocketAddr>,
}

/// `recvmsg` on the transparent UDP listener, extracting the original
/// destination from the `IPV6_ORIGDSTADDR` control message.
#[cfg(target_os = "linux")]
pub fn recv_udp_with_orig_dst(fd: RawFd, buf: &mut [u8]) -> io::Result<ReceivedUdp> {
	unsafe {
		let mut src_storage: libc::sockaddr_storage = std::mem::zeroed();
		let mut iov = libc::iovec {
			iov_base: buf.as_mut_ptr().cast(),
			iov_len: buf.len(),
		};
		let mut cmsgbuf = [0u64; 16];
		let mut msg: libc::msghdr = std::mem::zeroed();
		msg.msg_name = &mut src_storage as *mut _ as *mut libc::c_void;
		msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
		msg.msg_iov = &mut iov;
		msg.msg_iovlen = 1;
		msg.msg_control = cmsgbuf.as_mut_ptr().cast();
		msg.msg_controllen = std::mem::size_of_val(&cmsgbuf) as _;
		let n = libc::recvmsg(fd, &mut msg, 0);
		if n < 0 {
			return Err(io::Error::last_os_error());
		}
		let Some(src) = socket_addr_from_storage(&src_storage) else {
			return Err(io::Error::new(
				io::ErrorKind::InvalidData,
				"unsupported source address family",
			));
		};
		let mut dst = None;
		let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
		while !cmsg.is_null() {
			let hdr = &*cmsg;
			if hdr.cmsg_level == libc::IPPROTO_IPV6 && hdr.cmsg_type == IPV6_ORIGDSTADDR {
				let data_len = hdr.cmsg_len as usize - libc::CMSG_LEN(0) as usize;
				if data_len >= std::mem::size_of::<libc::sockaddr_in6>() {
					let data = libc::CMSG_DATA(cmsg);
					let sin6 = *(data as *const libc::sockaddr_in6);
					let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
					let port = u16::from_be(sin6.sin6_port);
					let flowinfo = u32::from_be(sin6.sin6_flowinfo);
					dst = Some(SocketAddr::V6(SocketAddrV6::new(
						ip,
						port,
						flowinfo,
						sin6.sin6_scope_id,
					)));
				}
			}
			cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
		}
		if msg.msg_flags & libc::MSG_TRUNC != 0 {
			return Err(io::Error::new(
				io::ErrorKind::InvalidData,
				"truncated UDP datagram",
			));
		}
		Ok(ReceivedUdp {
			len: n as usize,
			src,
			dst,
		})
	}
}

#[cfg(target_os = "linux")]
unsafe fn socket_addr_from_storage(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
	match storage.ss_family as libc::c_int {
		libc::AF_INET => {
			let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
			let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
			Some(SocketAddr::new(IpAddr::V4(ip), u16::from_be(sin.sin_port)))
		},
		libc::AF_INET6 => {
			let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
			let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
			Some(SocketAddr::V6(SocketAddrV6::new(
				ip,
				u16::from_be(sin6.sin6_port),
				u32::from_be(sin6.sin6_flowinfo),
				sin6.sin6_scope_id,
			)))
		},
		_ => None,
	}
}

/// A stream that replays already-consumed prefix bytes before delegating to the
/// inner stream. Used after SNI sniffing consumed part of a TCP stream.
pub struct PrefixStream<S> {
	inner: S,
	prefix: Vec<u8>,
	pos: usize,
}

impl<S> PrefixStream<S> {
	pub fn new(inner: S, prefix: Vec<u8>) -> Self {
		Self {
			inner,
			prefix,
			pos: 0,
		}
	}
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefixStream<S> {
	fn poll_read(
		mut self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
		buf: &mut tokio::io::ReadBuf<'_>,
	) -> std::task::Poll<io::Result<()>> {
		if self.pos < self.prefix.len() {
			let remaining = &self.prefix[self.pos..];
			let take = remaining.len().min(buf.remaining());
			buf.put_slice(&remaining[..take]);
			self.pos += take;
			return std::task::Poll::Ready(Ok(()));
		}
		std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
	}
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrefixStream<S> {
	fn poll_write(
		mut self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
		buf: &[u8],
	) -> std::task::Poll<io::Result<usize>> {
		std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
	}

	fn poll_flush(
		mut self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<io::Result<()>> {
		std::pin::Pin::new(&mut self.inner).poll_flush(cx)
	}

	fn poll_shutdown(
		mut self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<io::Result<()>> {
		std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
	}

	fn poll_write_vectored(
		mut self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
		bufs: &[io::IoSlice<'_>],
	) -> std::task::Poll<io::Result<usize>> {
		std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
	}

	fn is_write_vectored(&self) -> bool {
		self.inner.is_write_vectored()
	}
}

/// Convert an address error into an anyhow error with context.
#[allow(dead_code)]
pub(crate) fn addr_err(addr: SocketAddr, e: io::Error) -> anyhow::Error {
	anyhow!("{addr}: {e}")
}
