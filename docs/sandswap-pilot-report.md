# Sandswap internal production pilot report

Real end-to-end pilot of the Sandswap fork egress gateway on a single host
using the Sandswap binaries from `output/` (no Kubernetes), with sandlot
updated to a build containing the fixes merged in sandswap PR #126.

## Topology

- Sandswap single-node deployment: `deploy/baremetal/deploy-single-node.sh
  --skip-build --no-tls --pool small:1` (later resized to `medium:1` for the
  Ubuntu template), merged `exec,prov` sandlot, memory-store gateway.
- Guest network: `backend: routed-ipv6`, `v6_prefix: fd00:5341:4e01::/48`,
  `iid_template: agent:32,sandfs:32`, `require_egress_binding: true`,
  `vm_to_vm: deny`, `egress_baseline: on`, `bind_backend` disabled (default).
  The pilot runs a sandlot binary built from the fix commit merged in
  sandswap PR #126 (issues #124, #125; see "Findings") so neither the
  Carrier A binding-region workaround nor the anycast-route guard is needed.
- Egress data plane runs in a dedicated network namespace
  `sandswap-egress` (systemd `NetworkNamespacePath`), connected by veth
  `veth-egw` <-> `veth-egw-ns` (`fd00:5341:4eaa::/64`).
  - Host policy routing: `from fd00:5341:4e01::/48 lookup 200 pref 100`,
    `default via fd00:5341:4eaa::2 dev veth-egw table 200` — sandbox traffic
    is routed to the egress namespace **after** the sandlot TAP postrouting
    identity SNAT.
  - Inside the namespace: nftables `tproxy ip6 to :15080` (TCP) / `:15081`
    (UDP), policy route `fwmark 0x1 lookup 100` + `local ::/0 dev lo table
    100`, forwarding enabled, and a fail-closed forward drop for the sandbox
    prefix.
- `sandswap-policyd` (127.0.0.1:18080, inside the egress namespace) and
  `agentgateway` fork (with `sandswap` crate egress runtime) run as systemd
  units `sandswap-egress-policyd.service` and
  `sandswap-egress-gateway.service`; TPROXY/namespace setup is
  `sandswap-egress-tproxy.service`. The former anycast-route workaround
  (`sandswap-egress-anycast-guard.service`) is disabled.
- Test origin for validation: network namespace `pilot-origin` with veth
  `veth-origin` (`2001:db8::1/64`) <-> `veth-origin-srv`
  (`2001:db8::2/64`), running an HTTP origin `2001:db8::2:8080`, UDP echo
  `2001:db8::2:5353`, and HTTPS origin `api.pilot.test:8443` (certificate
  signed by a private upstream CA; `/etc/hosts` maps `api.pilot.test` to
  `2001:db8::2`). **Test-only scaffolding, not part of the production
  service.**

## Validation performed and results

| Check | Result |
|---|---|
| Single-node deploy health, pool ready, merged exec+prov roles | Pass |
| `require_egress_binding` accepted with routed-IPv6 + IID template | Pass |
| Mount stamp: TAP identity `/128` e.g. `fd00:5341:4e01:1:feff:77a3:6c51:80c8`, SNAT map element, binding region `mounted epoch=… agent=agent-feff77a3 sandfs=sandfs-6c5180c8` | Pass |
| Unmount/exec-kill: identity `/128`, SNAT map element and binding entry cleared | Pass |
| Guest TCP allow (busybox `wget` to `http://[2001:db8::2]:8080/`): HTTP 200 `PILOT-OK` | Pass |
| Default-deny destination (`2001:db8::9:8080`): connection refused | Pass |
| Dynamic policy revocation / restore (remove and re-add allow rule; 2 s TTL): denied then allowed | Pass |
| Per-SandFS isolation (second SandFS `sandfs-6bd40ce3` under same agent): denied while `sandfs-6c5180c8` allowed; audit records `identity_sandfs=Some("sandfs-6bd40ce3") decision="deny"` | Pass |
| Guest UDP allow (static UDP client uploaded via `/agent/file`, `2001:db8::2:5353`): response `echo:hi` | Pass |
| Real HTTPS MITM (Ubuntu 24.04 sandbox, `curl -k https://api.pilot.test:8443/v1/test`): intercepted, origin received `x-pilot: l7` and `authorization: Bearer pilot-secret`, returned `MITM-OK pilot=True auth=True HTTP=200` | Pass |
| HTTPS MITM L7 deny (`/v2/test`): HTTP 403 `sandswap egress denied`; audit decision deny with method/path/authority | Pass |
| Audit logs: `sandswap::audit` events carry agent/sandfs identity, destination, SNI, rule, decision, HTTP attributes | Pass |
| Prometheus metrics (`[fd00:5341:4eaa::2]:15090/metrics`): tcp allowed/denied, UDP datagrams/sessions, policy lookups, MITM handshakes, HTTP requests/denials | Pass |
| Post-fix rerun with fixed sandlot (merged in PR #126): `bind_backend` off, anycast guard disabled; mount stamp present with fresh epoch, guest TCP HTTP 200 `PILOT-OK`, HTTPS MITM `/v1/test` 200 with injected headers/credential and `/v2/test` 403, no global `anycast <subnet>::` route on the TAP | Pass |

Note: busybox `wget --no-check-certificate` in the `rootfs:v1` template
stalled during the TLS handshake against the MITM listener (client-side
TLS implementation limitation); the standard Ubuntu template with `curl`
completed TLS interception and L7 enforcement correctly.

## Findings (fixed in Sandswap)

1. **Carrier B stamp skipped when Carrier A binding backend is off** —
   fixed and merged in sandswap PR #126 (issue #124). `publishBindingLocked` now runs
   `SetMountIdentity` with a fresh epoch when `h.bind == nil`, and
   `initBindingSlot` seeds `bindEpoch` without a binding region. Pilot
   workaround `bind_backend: shm` is no longer used.
2. **Guest boot address collides with host subnet-router anycast route** —
   fixed and merged in sandswap PR #126 (issue #125). Provision and Reclaim now remove
   the host's automatic local `anycast <subnet>::` route for each TAP's
   `/64` via rtnetlink, so return traffic to the guest boot address
   `<subnet>::` is forwarded out the TAP. Pilot workaround
   `sandswap-egress-anycast-guard.service` is disabled.
3. **SNAT order vs TPROXY placement** — the identity SNAT is installed in
   postrouting on the sandlot TAP; a TPROXY rule on the same host namespace
   sees the pre-SNAT boot address. Routing sandbox prefix traffic to a
   separate egress namespace (policy route after SNAT) yields the stamped
   identity address at the TPROXY ingress, matching the centralized egress
   gateway topology.

## Operational notes for this pilot host

- Services: `sandswap-gateway`, `sandswap-sandlot`,
  `sandswap-egress-tproxy`, `sandswap-egress-policyd`,
  `sandswap-egress-gateway` (`sandswap-egress-anycast-guard` disabled after
  the sandswap fix merged).
- Configs: `/etc/sandswap/{gateway,sandlot,egress-gateway,egress-policy}.yaml`;
  test CA/leaf files under `/etc/sandswap/pilot-tls/`; test credential
  `pilot-secret` in `egress-gateway.yaml` must be replaced with a real secret
  for production.
- Test-only cleanup (not required for the production stack): delete
  `pilot-origin` netns/`veth-origin`, stop the pilot origin scripts, remove
  the `api.pilot.test` line from `/etc/hosts`, remove `/etc/sandswap/pilot-tls`
  and the test credential rule; delete test SandFS records if desired.
- Local privileged TPROXY unit/e2e test remains in
  `crates/sandswap/tools/tproxy-e2e.sh`.
