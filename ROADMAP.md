# RouteDoctor development roadmap

See [the detailed feature plan](docs/FEATURES.md) for the current comparison,
proposed operator workflows, repair boundaries and acceptance criteria.

## Implemented

- Rust 0.3.0 implementation; Go reference archived locally in `legacy/go/` and excluded from the repository.

- Native TCP reverse pivot with a local SOCKS5 CONNECT listener.
- Certificate pinning and pairing token.
- Direct TCP probe from the pivot and an end-to-end SOCKS connection probe.
- Linux attack and Windows amd64 pivot binaries.
- In 0.2.2, no artwork in pivot mode; concise blue/yellow status, Windows CRLF,
  automatic terminal color detection and explicit color overrides.
- In 0.2.3, the same status colors apply to attack mode; artwork stays plain.

Lab pairing with a Windows pivot has been demonstrated. End-to-end destination
access and WinRM rendering of the latest build still need confirmation.

## Capabilities to build

| Feature | Upstream reference | RouteDoctor status / intended work |
| --- | --- | --- |
| TUN and route management | Ligolo-ng | Planned: Linux TUN first, subnet selection, route conflict checks, cleanup |
| Heartbeat and reconnect | Chisel and Ligolo-ng | Planned: detect stale sessions, reconnect with backoff; existing TCP streams can fail |
| Multiple streams over one connection | Chisel and Ligolo-ng | Planned: replace per-stream TLS connections with multiplexing |
| TCP port forwards and reverse listeners | Chisel and Ligolo-ng | Planned: explicit listener and destination mappings |
| UDP support | Chisel and Ligolo-ng | Planned; current SOCKS transport is TCP only |
| ICMP echo through TUN | Ligolo-ng | Planned separately from TCP/UDP; not raw-packet transparency |
| Multiple pivot sessions | Ligolo-ng | Planned: session selection, separate routes/listeners per pivot |

Primary references: [Ligolo-ng README](https://github.com/nicocha30/ligolo-ng#features),
[Chisel README](https://github.com/jpillora/chisel#features).
These projects are behavior references. RouteDoctor runs its own transport.

## Proposed RouteDoctor focus

These are product directions, not verified claims that no other tool implements them:

1. **Connection path evidence.** Correlate each local request with a pivot request ID,
   pivot hostname, actual outgoing socket address and destination. State exactly
   what this evidence proves; distinguish it from an independent packet capture.
2. **Layer-specific diagnosis.** Separate control connection, TLS, data channel,
   proxy negotiation, pivot DNS, destination refusal and destination timeout.
   Give evidence first; do not label an unexplained timeout as a confirmed firewall block.
3. **Route checks.** Detect VPN overlap and protect the control connection when TUN
   support is introduced. Diagnose the selected route before changing it.
4. **Repair and verification.** Retry transient failures and re-test. Change only
   RouteDoctor-owned interface/route state; expose a reviewable change plan for
   existing operator routes.

Recommended order: finish the two-host SOCKS validation, implement TUN with route
checks, then heartbeat/recovery and multiplexing. Feature priority remains open
pending the operator's choice; none of the planned items above is advertised as implemented.
