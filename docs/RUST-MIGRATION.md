# Rust migration: 0.3.0

Rust is the active implementation from 0.3.0 onward. The Go 0.2.3 reference
is preserved locally under `legacy/go/` and excluded from the repository. Existing Go build artifacts are archived
under the ignored `dist/legacy-go/` directory when present.

## Preserved behavior

- One executable with attack and pivot roles, plus the `--connect` pivot shortcut.
- Local loopback SOCKS5 TCP CONNECT listener, default port 1080.
- Ephemeral self-signed TLS certificate and exact SHA-256 certificate pinning.
- Pairing token, newline-delimited control JSON and u16-prefixed data handshakes.
- Direct TCP probe on the pivot and end-to-end SOCKS connection probe.
- Plain plague doctor artwork on attack only; blue/yellow status on both roles.
- `--color auto|always|never`, `NO_COLOR`, Windows CRLF status and `--version`.

The Go wire formats are retained deliberately, but mixed Go/Rust sessions have
not been integration-tested. Deploy the same Rust build to both lab hosts.

## Structure

| Module | Responsibility |
| --- | --- |
| `src/main.rs` | Process lifecycle, role dispatch and Ctrl-C |
| `src/cli.rs` | Argument parsing and validation |
| `src/output.rs` | Artwork, two-color status, Windows terminal handling |
| `src/protocol.rs` | Bounded wire framing, token comparison and request IDs |
| `src/tls.rs` | Certificate generation, certificate pin and TLS signature checks |
| `src/attack.rs` | Pairing, local SOCKS listener and data stream correlation |
| `src/pivot.rs` | Peer information, destination dial and TLS data callbacks |
| `src/socks.rs` | SOCKS5 negotiation and connection probes |

Tokio manages async I/O. rustls/tokio-rustls provide TLS, with ring as the crypto
provider. rcgen generates the ephemeral certificate. No external tunneling
program or crypto CLI is executed.

## Lifecycle and resource behavior

The session owns its Tokio task set. Dropping the session cancels owned tasks
and closes their sockets. A persistent control reader avoids partial-message
loss when another operation completes. Request guards remove pending IDs on
completion or cancellation; late data connections are dropped. Each side caps
concurrent streams at 256. These are bounds, not throughput guarantees.

The control connection has no heartbeat or reconnect loop yet. TUN, UDP,
multi-session support and automatic repairs remain roadmap work.

## Build and verify

```sh
cargo fetch
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
sh scripts/build.sh all
./routedoctor --version
```

The committed `Cargo.lock` fixes dependency resolution. For Windows cross-builds
on Linux, install the `x86_64-pc-windows-gnu` Rust target and MinGW-w64 linker.
The linker is configured in `.cargo/config.toml`. Runtime support is determined
by the Rust toolchain and dependency versions; a PE file's header alone does not
prove compatibility with an older Windows release.

## Validation boundaries

Memory-based unit tests cover CLI roles and invalid arguments, protocol framing,
SOCKS negotiation, a real pinned TLS handshake, TLS payload transfer and rejection
of a wrong certificate pin. They do not prove OS routing or WinRM rendering.

The local network smoke test starts an HTTP fixture and two RouteDoctor processes:

```sh
python3 scripts/lab-smoke.py --binary ./routedoctor
```

It checks SOCKS CONNECT, returned HTTP bytes and half-close handling. It requires
permission to create loopback sockets and must be run outside the development
sandbox if sockets are denied. It is not a substitute for Linux-to-Windows testing.

For the two-host lab, upload `dist/routedoctor.exe`, verify `RouteDoctor 0.3.1` with
`--version`, start the Linux attack role and run its newly printed pivot command.
After pairing, verify a TCP service through SOCKS. For direct-VPN overlap, use an
explicit SOCKS client and an independent packet capture to establish the path.

Any claim of end-to-end lab success must identify which test was actually run.

## Verification recorded during the migration

- Rust toolchain: `rustc 1.99.1`, Cargo `1.99.1`.
- `cargo test --locked`: 14 tests passed, including the in-memory TLS handshake,
  payload transfer and wrong-pin rejection.
- `cargo clippy --locked --all-targets -- -D warnings`: passed on Linux.
- Release build: `x86_64-unknown-linux-gnu` and `x86_64-pc-windows-gnu` passed.
- CLI smoke checks: version, role help, plain attack artwork, no pivot artwork,
  status colors, plain-output override and nonzero failure exits passed.
- Archived Go source: its original tests still passed after relocation.
- `scripts/lab-smoke.py`: could not create its HTTP fixture socket inside the
  development sandbox (`PermissionError: Operation not permitted`). A run on
  a host with normal loopback permissions is still required.
- Windows executable was cross-built and its imports inspected; execution in
  Windows/WinRM is still a separate lab check.
