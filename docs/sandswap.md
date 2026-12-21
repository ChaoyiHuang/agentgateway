# Sandswap egress integration

This downstream fork integrates Sandswap's IPv6-carried sandbox identity
(Carrier B) into agentgateway and ships a transparent IPv6 egress data plane:

- Source IPv6 IID → `(deployment, agentId, sandfsId, epoch)` identity,
  exposed to CEL as `source.sandswap`.
- Transparent IPv6 TCP/UDP interception (TPROXY + original destination),
  with SNI passthrough policy and UDP support for QUIC and DNS.
- Dynamic per-identity policy fetched from a standalone policy service
  (`crates/sandswap-policyd`); fail-closed default deny with built-in
  metadata/loopback/link-local block list.
- Sandswap logic lives in `crates/sandswap`; agentgateway core hooks are
  limited to config parsing, `SourceContext.sandswap`, and starting the
  in-process runtime at gateway startup. The `sandswap` runtime is part of
  the agentgateway process and runs on the agentgateway host (egress gateway
  host), not on the Sandlot host. Built-in agentgateway LLM/MCP routing is
  not required and stays unused for egress.

## Configuration

Declare deployments (site prefix + IID template) and the egress data plane:

```yaml
config:
  sandswap:
    deployments:
      - name: prod-a
        prefix: fd00:5341:4e01::/48
        iidTemplate: agent:32,sandfs:32
      - name: prod-b
        prefix: fd00:5341:4e02::/48
        iidTemplate: deployment:16=42,agent:32,epoch:16
    egress:
      tcpPort: 15080          # TPROXY target for TCP (0 disables TCP)
      udpPort: 15081          # TPROXY target for UDP/QUIC/DNS (0 disables UDP)
      policy:
        url: http://sandswap-policyd:18080
        token: change-me      # optional bearer token
        timeoutMs: 2000
        cacheTtlSeconds: 30
        negativeCacheTtlSeconds: 5
      extraBlockedCidrs: ["10.0.0.0/8"]
      sniSniffTimeoutMs: 3000
      connectTimeoutMs: 10000
      maxConnections: 10000
      udpSessionIdleTimeoutMs: 60000
      metricsPort: 15090        # optional Prometheus /metrics listener on [::]:port
      auditLog: true            # emit structured audit events at info level
      drainTimeoutMs: 5000      # grace period for active TCP connections on drain
      dnsServers: ["10.0.0.53"] # optional: only allow port 53 to these resolver IPs
      credentials:
        openai:
          header: Authorization
          prefix: "Bearer "
          env: OPENAI_API_KEY
      mitm:
        caCertFile: /etc/sandswap/mitm-ca.pem
        caKeyFile: /etc/sandswap/mitm-ca.key
        leafTtlSeconds: 3600
        cacheCapacity: 1024
        upstreamCaCertFile: /etc/sandswap/upstream-ca.pem  # optional private roots
        clientCertFile: /etc/sandswap/upstream-client.pem    # optional upstream mTLS
        clientKeyFile: /etc/sandswap/upstream-client.key
```

`metricsPort` exposes Prometheus counters at `GET /metrics` (TCP/UDP
connections, policy lookups/failures, MITM handshakes, HTTP requests/denials,
credential failures). `auditLog` emits a structured `sandswap::audit` event
for allow/deny decisions at info level (debug when disabled).

`mitm` enables HTTPS interception (`inspection: tlsIntercept` rules). The CA
private key stays on the gateway; the CA public certificate must be trusted by
the sandbox rootfs template. Leaf certificates are generated per SNI and
cached. `credentials` defines named secret headers; prefer `env` over inline
`value`. Intercepted traffic negotiates HTTP/2 or HTTP/1.1 via ALPN with the
client and upstream, verifies upstream certificates against the gateway's
native trust roots plus optional extra roots from `mitm.upstreamCaCertFile`,
and optionally presents a client certificate from `mitm.clientCertFile` /
`mitm.clientKeyFile`. `drainTimeoutMs` lets active TCP connections finish
during shutdown; `dnsServers` restricts port 53 traffic to the listed resolver
IPs.

`iidTemplate` uses the same grammar and constraints as sandlot's
`-iid-template` flag:

- Fields are comma-separated `name:width`, laid out most-significant first,
  and must total exactly 64 bits.
- Known fields: `agent`, `sandfs`, `epoch`, `rand`, `deployment`.
- `agent` and `sandfs` carry the identifier's 32-bit hex suffix verbatim and
  must be exactly 32 bits wide. The gateway reconstructs full ids as
  `agent-<8 lowercase hex>` and `sandfs-<8 lowercase hex>`.
- `epoch` and `rand` may take any width.
- `deployment` is an operator-assigned constant, written into the template as
  `deployment:16=42`; its decoded bits must match the configured value.
- Prefixes must be IPv6 CIDRs with a prefix length of at most 64 (the low 64
  bits hold the IID).

Multiple deployments may share a prefix when their templates are
disambiguated by `deployment=...`; entries are tried in configuration order
and the first matching deployment wins.

The egress runtime only starts when `config.sandswap.egress` is present and
enabled. Bind failures fail gateway startup (fail-closed).

## Identity and CEL

`source.sandswap` is present when a connection's source IPv6 address falls in
a configured deployment prefix, its IID is not all-zero, and all `deployment`
fields match. Only fields present in the template are populated:

```cel
source.sandswap.deployment == 42
source.sandswap.agentId == "agent-1b2c3d4e"
source.sandswap.sandfsId == "sandfs-abcdef01"
source.sandswap.epoch == 4660
```

`source.sandswap` is absent for unidentified sources, including the guest's
all-zero boot IID (`<subnet>::`) before mount and after unmount. Fields not
present in the template are absent as well; use `has(source.sandswap)` /
`has(source.sandswap.epoch)` to test presence. Existing agentgateway CEL
policies and log fields can use it directly.

## Dynamic policy service

`crates/sandswap-policyd` is a standalone HTTP service:

```bash
cargo run -p sandswap-policyd -- \
  --config docs/sandswap-policy.example.yaml \
  --listen 127.0.0.1:18080 \
  --token change-me   # optional; also read from SANDSWAP_POLICY_TOKEN
  # optional TLS/mTLS:
  # --tls-cert server.pem --tls-key server.key [--client-ca clients-ca.pem]
```

Endpoints:

- `POST /v1/policy` — JSON body is the identity:
  `{"deployment":42,"agentId":"agent-1b2c3d4e","sandfsId":"sandfs-abcdef01","epoch":7}`
  (only fields present in the template are sent).
- `GET /healthz` — readiness probe.

The policy file is reloaded automatically when its mtime changes; a failed
reload keeps serving the last good file. The first matching selector wins; if
none matches, `default` is returned, else HTTP 404 (the gateway treats 404 as
deny and caches it for `negativeCacheTtlSeconds`). Any policy-service error is
fail-closed (deny).

Policy document:

```yaml
policyId: agent-1b2c3d4e
generation: 3
ttlSeconds: 30
defaultAction: deny
rateLimit:
  tcpConnectionsPerSecond: 50
  udpSessionsPerSecond: 50
  httpRequestsPerSecond: 200
  burst: 100
rules:
  - id: openai-https
    action: allow
    protocols: [tcp]
    ports: [443]
    sni: ["api.openai.com", "*.openai.com"]
  - id: openai-mitm
    action: allow
    protocols: [tcp]
    ports: [443]
    sni: ["api.openai.com"]
    inspection: tlsIntercept
    http:
      methods: [POST]
      pathPrefixes: ["/v1/"]
      authorities: ["api.openai.com"]
      requestBody:
        maxBytes: 1048576
        blockPatterns: ["password"]
      responseBody:
        maxBytes: 4194304
        blockPatterns: ["secret"]
    setHeaders:
      X-Sandswap: "1"
    credentials: ["openai"]
  - id: plain-http
    action: allow
    protocols: [tcp]
    ports: [80]
    destinationCidrs: ["203.0.113.0/24"]
    inspection: http
    http:
      authorities: ["packages.example.com"]
      pathPrefixes: ["/public/"]
  - id: dns
    action: allow
    protocols: [udp, tcp]
    ports: [53]
    destinationCidrs: ["8.8.8.8/32", "2001:4860:4860::8888/128"]
  - id: deny-example
    action: deny
    destinationCidrs: ["203.0.113.9/32"]
```

Rule semantics:

- `protocols` empty matches TCP and UDP; `ports` empty matches any port;
  `destinationCidrs` matches the original destination IP; `sni` matches the
  sniffed TLS SNI (exact hostname, `*.example.com` suffix wildcard, or `*`).
- **Deny rules override allow rules.** If no rule matches, `defaultAction`
  applies (default: deny).
- A rule with `sni` defaults to **TLS SNI passthrough**: on match, the gateway
  dials the resolved SNI hostname at the original destination port (never the
  client-chosen IP), and re-checks the resolved addresses against the blocked
  CIDR list.
- Setting `inspection: tlsIntercept` (or adding HTTP constraints/effects to an
  SNI rule) enables **HTTPS interception**: the gateway terminates TLS with a
  cached leaf certificate for the SNI, applies per-request `http` rules and
  `setHeaders`/`credentials` effects, and connects upstream with TLS
  verification of the SNI host. When `http.authorities` is empty the request
  authority must equal the TLS SNI host.
- `inspection: http` inspects plaintext HTTP; it requires `protocols: [tcp]`,
  non-empty `destinationCidrs`, and non-empty `http.authorities`. The gateway
  dials the original destination.
- A rule without `sni` and without HTTP fields is an L4 rule: on match, the
  gateway dials the original destination address (IPv4 or IPv6).
- Request-level deny rules with `http` constraints are not applied at
  connection establishment; they deny matching HTTP requests after decryption.
- SNI rules never match UDP. QUIC/UDP 443 is denied unless an explicit UDP
  rule allows it; DNS over UDP/TCP 53 requires an explicit rule.
- `http.requestBody` / `http.responseBody` enforce body limits (`maxBytes`,
  default 1 MiB, max 64 MiB) and case-insensitive regex `blockPatterns`;
  exceeding or matching is denied (413/403/502). Response-body buffering
  disables streaming for that rule.
- `rateLimit` applies per-identity token buckets for new TCP connections, UDP
  sessions and HTTP requests; exceeding returns 429 (HTTP) or denies the flow.
- Inspected traffic supports HTTP/1.1 and HTTP/2 (client and upstream negotiate
  ALPN; plaintext HTTP/2 requires prior knowledge and upstream uses HTTP/1.1).
  Upgrade requests (WebSocket) are tunneled only when the matched rule sets
  `http.allowUpgrades: true`; they use HTTP/1.1 upstream. HTTP/2 extended
  CONNECT upgrades are rejected.
- Built-in blocked CIDRs (loopback, link-local, cloud metadata IPv4/IPv6,
  multicast, unspecified) are always denied before policy evaluation.
  `extraBlockedCidrs` adds deployment-specific blocks (cluster/storage ranges).

## Deployment (centralized egress cluster)

The centralized topology separates the Sandlot nodes from the egress gateway
cluster:

- **Sandlot nodes**: run sandlot/sandvmm, stamp the identity into the guest
  source IPv6 address on the TAP, and route the sandbox site prefix to the
  egress gateway cluster. They do not run agentgateway, its in-process
  `sandswap` runtime, `sandswap-policyd`, or TPROXY rules.
- **Egress gateway hosts (agentgateway machines)**: run agentgateway with its
  in-process `sandswap` runtime and the TPROXY interception rules. The
  `sandswap` runtime executes inside agentgateway on this host, not on the
  Sandlot host. They do not run sandlot. `sandswap-policyd` can run on the
  gateway host or as a separate policy service; outbound connections originate
  from the egress gateway, and return traffic is relayed back to the sandbox
  source address.

Sandlot nodes route the sandbox site prefix to the egress gateway cluster
(ECMP/anycast; one flow lands on one gateway). The gateway node intercepts the
prefix with TPROXY, preserving the original source (identity) and original
destination:

```bash
sysctl -w net.ipv6.conf.all.forwarding=1
ip -6 rule add fwmark 0x1 lookup 100
ip -6 route add local ::/0 dev lo table 100

nft add table inet sandswap_egress
nft 'add chain inet sandswap_egress prerouting { type filter hook prerouting priority mangle; policy accept; }'
nft 'add rule inet sandswap_egress prerouting ip6 saddr fd00:5341:4e01::/48 meta l4proto tcp meta mark set 0x1 tproxy ip6 to :15080 accept'
nft 'add rule inet sandswap_egress prerouting ip6 saddr fd00:5341:4e01::/48 meta l4proto udp meta mark set 0x1 tproxy ip6 to :15081 accept'
# Fail closed: any sandbox traffic not intercepted must not be forwarded.
nft 'add chain inet sandswap_egress forward { type filter hook forward priority filter; policy accept; }'
nft 'add rule inet sandswap_egress forward ip6 saddr fd00:5341:4e01::/48 drop'
```

Requirements:

- The gateway must not SNAT sandbox traffic before interception; the source
  address is the identity.
- The site boundary must filter spoofed source addresses in the Sandswap site
  prefix(es).
- TPROXY socket options require `CAP_NET_ADMIN` (or root).
- `agentgateway` must be configured with the same prefix and `iidTemplate` as
  the sandlot hosts (`-network-backend=routed-ipv6`, `-iid-template`, egress
  baseline on, `-require-egress-binding` in production).
- Each UDP session uses an outbound socket from the gateway plus a transparent
  reply socket bound to the original destination so replies reach the sandbox
  with the expected source address.
- Local privileged end-to-end test (network namespaces + nftables TPROXY +
  TCP/UDP + identity + policy + metrics):
  `sudo bash crates/sandswap/tools/tproxy-e2e.sh` after building
  `cargo build -p sandswap --example egress-server -p sandswap-policyd`.

Current scope: L4 policy for TCP/UDP, TLS SNI passthrough, HTTPS interception
with dynamic CA and HTTP/1.1 + HTTP/2 per-request rules/header/credential
effects, WebSocket upgrade tunneling (opt-in per rule via `http.allowUpgrades`),
plaintext HTTP inspection, UDP/QUIC/DNS (with optional DNS resolver allowlist),
dynamic policy service (HTTP or TLS/mTLS + bearer token), graceful drain grace
period, Prometheus metrics, structured audit logging, default-deny and hard
blocks. QUIC SNI classification is not implemented (QUIC remains governed by L4 UDP
rules; deny by default to force TCP fallback), and HTTP/2 extended CONNECT
upgrades are not supported (HTTP/1.1 upgrades are supported).

## Notes

- The identity is derived from the network source address; policies should
  default-deny connections without a Sandswap identity.
- `agent:32,sandfs:32` has no `epoch` field (the 64-bit IID is full). Use
  `agent:32,epoch:32` or `agent:32,epoch:16,rand:16` when per-remount
  freshness is required, or `sandfs:32,epoch:32` for per-SandFS freshness.
- Run `cargo test -p sandswap -p sandswap-policyd` for unit tests.
- Real single-host pilot validation report: [sandswap-pilot-report.md](sandswap-pilot-report.md).
