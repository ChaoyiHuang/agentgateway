# Sandswap integration and development guide

This downstream fork of agentgateway (`v1.8.1` base) integrates Sandswap
sandbox IPv6 identity (Carrier B) with a transparent L4–L7 egress data plane.
Configuration and policy syntax live in [sandswap.md](sandswap.md); real
single-host validation is in
[sandswap-pilot-report.md](sandswap-pilot-report.md).

agentgateway has no runtime plugin ABI, so Sandswap support is kept in two
workspace crates with a small set of hooks in the agentgateway core:

- `crates/sandswap`: identity parsing, policy client, transparent TCP/UDP,
  SNI passthrough, HTTPS interception, HTTP L7, metrics, audit, rate limits.
  This crate is compiled into agentgateway; its runtime runs in-process on
  the agentgateway (egress gateway) host, not on the Sandlot host.
- `crates/sandswap-policyd`: standalone dynamic policy service.
- Agentgateway core: config parsing, `SourceContext.sandswap` for CEL, and
  runtime startup/shutdown. Built-in LLM/MCP routing is not used for egress.

## Data flow

```text
sandbox on Sandlot node
  │  source IPv6 IID carries identity (stamped by sandlot TAP SNAT)
  │  site prefix routed to the egress gateway cluster
  ▼
Egress gateway host (agentgateway machine)
  TPROXY (TCP 15080 / UDP 15081)
  ▼
agentgateway in-process sandswap runtime (agentgateway host, not Sandlot host)
  ├─ identify(source IPv6) → deployment/agent/sandfs/epoch
  ├─ fetch policy from sandswap-policyd (cached, fail-closed default deny)
  ├─ L4 protocol/port/CIDR/DNS checks, per-identity rate limit
  ├─ TCP: SNI sniff
  │    ├─ passthrough / SNI forwarding
  │    ├─ tlsIntercept → MITM → HTTP L7 policy, header/credential injection
  │    └─ plain HTTP proxy
  └─ UDP/QUIC/DNS session forwarding
```

Identity is always derived from the kernel-observed connection source address,
never from guest-provided headers. An all-zero boot IID or any source outside
the configured deployment prefixes has no identity and is denied by default.

## Agentgateway core hooks

| File | Responsibility |
|---|---|
| `Cargo.toml` | Workspace members and `sandswap` dependency |
| `crates/agentgateway/Cargo.toml` | `sandswap` dependency; `schema` feature forwarding |
| `crates/agentgateway/src/lib.rs` | `pub use sandswap`; `sandswap` field on `RawConfig` and `Config` |
| `crates/agentgateway/src/config.rs` | Parse and validate `config.sandswap` |
| `crates/agentgateway/src/cel/types.rs` | `SourceContext.sandswap: Option<SandswapIdentity>` exposed as CEL `source.sandswap` |
| `crates/agentgateway/src/proxy/gateway.rs` | Populate `source.sandswap` from `config.sandswap.identify(peer_addr.ip())` at both source-context construction sites |
| `crates/agentgateway/src/app.rs` | Bind the egress runtime at startup (failure fails startup), run it on the data-plane pool with drain, `block_shutdown: true` |
| Tests / schema / docs | Update `sandswap: None` literals; regenerate schema; Sandswap docs and pilot report |

Production core changes are deliberately small and isolated; most changes in
the fork are inside the two new crates plus tests, generated schema, and docs.

## `crates/sandswap`

| Module | Responsibility |
|---|---|
| `identity.rs` | Parse deployment prefix + IID template (`agent:32`, `sandfs:32`, `epoch`, `rand`, `deployment`) into `SandswapIdentity`; CEL type integration |
| `config.rs` | `config.sandswap` raw/parsed types, validation, blocked CIDRs, MITM, credentials, DNS, drain defaults |
| `policy.rs` | `sandswap-policyd` HTTP client (TTL/negative cache, in-flight dedup, bearer token, fail-closed), policy DSL validation/evaluation, rule effects, rate-limit config |
| `sni.rs` | TLS ClientHello SNI extraction |
| `tcp.rs` | Transparent TCP accept with original destination; dispatch to SNI passthrough, TLS intercept, plain HTTP, or direct forwarding; drain, audit, metrics |
| `udp.rs` | Transparent UDP/QUIC/DNS session forwarding and reply socket handling |
| `mitm.rs` | Dynamic CA leaf issuance/cache, upstream TLS verification, private upstream CA roots, upstream mTLS, ALPN h2/http1.1 |
| `http_proxy.rs` | HTTP/1.1 and HTTP/2 proxying, request/response body inspection, header/credential injection, opt-in Upgrade/WebSocket tunneling |
| `net.rs` | Linux transparent socket options, original-destination cmsg handling, `PrefixStream` |
| `egress.rs` | Shared `EgressContext`, `Runtime::bind` / `Runtime::run` |
| `observability.rs` | Prometheus metrics endpoint and structured audit logging |
| `ratelimit.rs` | Per-identity token buckets |
| `examples/egress-server.rs` | Standalone runtime loading a `config.sandswap` JSON document |
| `tools/tproxy-e2e.sh` | Privileged netns/nftables TPROXY end-to-end test |

## `crates/sandswap-policyd`

Standalone policy service:

- Policy file with `default` policy and `selectors` matching `deployment`,
  `agent_id`, `sandfs_id` (`*` wildcard), or `epoch`.
- `POST /v1/policy` lookup API and `GET /healthz`.
- mtime-based reload; parse failures keep the last good policy.
- Optional bearer-token auth, TLS, and mTLS client-certificate verification.

## Runtime modes

1. **Integrated gateway**: set `config.sandswap`; agentgateway on the
   egress gateway (agentgateway) host starts its in-process `sandswap` egress
   runtime at boot and exposes `source.sandswap` to CEL for other gateway
   traffic.
2. **Standalone egress process**: run the `egress-server` example or embed the
   `sandswap` crate in another process on the egress gateway host; only
   `sandswap-policyd` is required.

Deployment topology and TPROXY/nftables setup are documented in
[sandswap.md](sandswap.md#deployment-centralized-egress-cluster).

In the centralized topology, agentgateway runs on the egress gateway host(s),
not on the sandlot nodes:

- **Sandlot nodes** stamp the identity into the guest source IPv6 address on
  the TAP and route the sandbox site prefix to the egress gateway cluster.
  They do not run agentgateway, its in-process `sandswap` runtime,
  `sandswap-policyd`, or TPROXY rules.
- **Egress gateway hosts (agentgateway machines)** run agentgateway with its
  in-process `sandswap` runtime and the TPROXY interception rules; the
  `sandswap` runtime belongs to agentgateway on this host, not to the Sandlot
  host. They do not run sandlot. Outbound connections originate from the
  gateway host, and replies are relayed back to the sandbox source address.
- `sandswap-policyd` can run on the gateway host or as a separate policy
  service (HTTP or TLS/mTLS with bearer token).

The single-host pilot co-locates the sandlot and egress roles in separate
network namespaces on one machine to emulate the separated layout; it does
not require Kubernetes.

## Adding a capability

Keep feature logic in `crates/sandswap`; touch agentgateway core only for
cross-cutting hooks.

1. **Configuration**: add fields and validation in
   `crates/sandswap/src/config.rs`; update `docs/sandswap.md` and the policy
   example; regenerate schema with `cargo xtask schema` when config/CEL
   changes.
2. **Identity/template**: change `identity.rs`; keep template grammar and
   64-bit layout aligned with sandlot `iid.go`; test zero IID, deployment
   mismatch, shared prefixes, and CEL materialization.
3. **Policy**: extend `policy.rs` types, validation, evaluation, and
   `RuleEffects`. Policy documents are shared with `sandswap-policyd`; add
   selector changes there only if needed.
4. **Data plane**: implement new forwarding/protocol behavior in `tcp.rs` or
   `udp.rs`; HTTP behavior in `http_proxy.rs`; TLS behavior in `mitm.rs` /
   `sni.rs`. Share state through `EgressContext`, emit audit events with
   `sandswap_audit!`, and add counters in `observability.rs`.
5. **Core hooks**: only when new connection metadata is needed, add an
   optional field to `SourceContext` in `cel/types.rs` and populate it in
   `proxy/gateway.rs` from connection metadata. Never use request headers to
   derive Sandswap identity. Keep new startup/shutdown work in `app.rs`.
6. **Tests**:

```bash
cargo test -p sandswap -p sandswap-policyd
cargo check -p agentgateway-app --no-default-features --features crypto-aws-lc
cargo build -p sandswap --example egress-server
cargo build -p sandswap-policyd
sudo bash crates/sandswap/tools/tproxy-e2e.sh
```

For real Sandswap validation, use a single-node deployment with the
`output/` binaries, `routed-ipv6` + matching `iidTemplate`, TPROXY namespace,
and `sandswap-policyd`; no Kubernetes deployment is required.
