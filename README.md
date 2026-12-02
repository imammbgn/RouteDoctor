# RouteDoctor

**One binary on each host. A working pivot, or a clear reason it failed.**

RouteDoctor is a Rust CLI that creates its own encrypted TCP pivot between an attack machine and a pivot host. The pivot connects back to the attack machine; RouteDoctor then opens a local SOCKS5 listener on the attack machine. Applications using that SOCKS endpoint reach TCP services through the pivot. The operator needs only the RouteDoctor binary on both hosts. Chisel and Ligolo-ng inspired the workflow; neither is installed, downloaded, or executed by RouteDoctor.

> [!IMPORTANT]
> **Early prototype — 0.3.1.** Unit tests include a real TLS handshake and data exchange over in-memory streams. The earlier Go prototype paired with a Windows lab host; the Rust Linux-to-Windows runtime test is still pending. See [migration and validation notes](docs/RUST-MIGRATION.md).

## Installation

Build RouteDoctor from source. You need Git, Rust/Cargo (installed with [rustup](https://rustup.rs/)), and a C compiler on the build machine. The current builds were tested with Rust 1.99.1. Keep `Cargo.lock` when checking out or sharing the source.

### 1. Clone the repository

```sh
git clone https://github.com/imammbgn/RouteDoctor.git routedoctor
cd routedoctor
```

### 2. Build for Linux

```sh
sh scripts/build.sh linux
./routedoctor --version
```

The script runs `cargo build --locked --release` and places the executable at `./routedoctor` and `dist/routedoctor-linux-amd64`. The Cargo output also remains at `target/release/routedoctor`.

### 3. Build the Windows pivot executable from Linux

Install MinGW-w64 so `x86_64-w64-mingw32-gcc` is available, then add the Windows Rust target and build:

```sh
rustup target add x86_64-pc-windows-gnu
sh scripts/build.sh windows
```

Upload `dist/routedoctor.exe` to the Windows pivot. The same build is also saved as `dist/routedoctor-windows-amd64.exe`. No Rust toolchain is needed on the pivot host.

To build both platforms together, run `sh scripts/build.sh all`.

## Quick start

On the **attack machine**, use an IP or DNS name reachable from the pivot:

```sh
./routedoctor attack --advertise 192.0.2.10 --probe 10.20.0.5:80
```

RouteDoctor prints a `routedoctor pivot --connect ... --token ... --fingerprint ...` command. Run that exact command on the **pivot host** with its copy of the binary. The pivot needs outbound TCP access to the attack machine on port **8787** by default. No separate backend port is needed.

For a Windows amd64 pivot, upload `dist/routedoctor.exe` from the Rust build. The attack terminal also prints a Windows command beginning with `.\routedoctor.exe pivot`. Supplying `--connect` selects the pivot role when `pivot` is omitted. Keep the advertised address and the pivot's `--connect` address identical; choose an address reachable from the pivot. After restarting the attack process, use its newly printed token and fingerprint. Deploy the same Rust build to both hosts; mixed Go/Rust sessions have not been integration-tested.

Pivot mode never prints ASCII artwork. This applies to both `pivot ...` and the `--connect ...` shortcut. It prints concise status on stdout, with Windows CRLF line endings:

```text
[CONNECTING] attack=192.0.2.10:8787
[CONNECTED] TLS verified; pairing accepted
[READY] SOCKS5 port 1080 on attack machine; TCP exits through this pivot
```

Titles, help and normal status use blue; usage examples, warnings and runtime errors use yellow. The plague doctor artwork remains plain. The default `--color auto` enables colors on a compatible local terminal. To force colors for the welcome/help screen, run `./routedoctor --color always`. In WinRM, use `--color always` to request ANSI colors, or `--color never` for plain output. A set `NO_COLOR` environment variable disables colors even with `--color always`. Check the uploaded version with `.\routedoctor.exe --version`; it should report `RouteDoctor 0.3.1`. Actual WinRM rendering still requires a lab check.

When paired, RouteDoctor prints a SOCKS5 address on the attack machine, `127.0.0.1:1080` by default. Point a SOCKS-aware application at it. For example:

```sh
curl --socks5-hostname 127.0.0.1:1080 http://10.20.0.5:80/
```

`--probe` is optional. With it, RouteDoctor tests the destination directly from the pivot and through SOCKS from the attack machine. Without it, RouteDoctor confirms the tunnel setup but cannot claim the destination is reachable.

## How it works

```text
ATTACK MACHINE                                      PIVOT HOST
RouteDoctor attack  ◀── pinned TLS + token ───────  RouteDoctor pivot
127.0.0.1:1080 SOCKS5  ─── TCP stream request ───▶  destination TCP service
```

The attack role creates an ephemeral TLS certificate and pairing token. The pivot pins the displayed certificate fingerprint and presents the token. Each SOCKS5 `CONNECT` opens a separate pivot-initiated TLS data connection, authenticated with the same token and a unique request ID. RouteDoctor relays bytes between the local application and the destination connection. The SOCKS listener binds only to loopback.

RouteDoctor reports which stage failed: control pairing, local SOCKS setup, pivot reachability to the destination, or the end-to-end SOCKS probe. Press **Ctrl-C** to close the listeners and connections.

## Scope and limits

- Current transport supports **TCP through SOCKS5 CONNECT**. It does not create a TUN interface or an OS route yet. Applications must use the SOCKS endpoint.
- One pivot host connects to each attack process. Multi-hop and UDP are not implemented.
- `--probe` tests one TCP destination. A successful probe does not verify every service behind the pivot.
- The Rust Linux-to-Windows network test is pending. The development sandbox prevents opening test sockets; an executable loopback test is provided for a host with normal socket permissions.

## Doctor identity

The terminal banner depicts a plague doctor with a wide hat, mask lenses, and a long beak. RouteDoctor uses a 68-column × 34-row ASCII banner; the original 76-column artwork and smaller variants are also preserved. Set `ROUTEDOCTOR_NO_BANNER=1` to hide it in scripts.

The self-contained [`doctor-identity/`](doctor-identity/README.md) folder holds all four ASCII sizes, the original source image, its generation prompt, the converter, and Rust/Go renderers. See [`IMPLEMENTATION.md`](doctor-identity/IMPLEMENTATION.md) for instructions to reuse the identity in Rust, Go, Python, or Node.js tools.

## Development

```sh
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --release
```

The build uses Tokio, rustls, ring and rcgen, plus serialization and OS helper crates. Dependencies are compiled into the executable. The certificate pin verifier also verifies TLS handshake signatures; it does not accept arbitrary certificates.

On a machine with normal loopback networking, run:

```sh
python3 scripts/lab-smoke.py --binary ./routedoctor
```

The earlier Go prototype is kept as a local reference and excluded from this repository. New work and release builds use Rust. See [`src/`](src/) and [`Cargo.toml`](Cargo.toml).

Feature comparison and proposed development order are in [ROADMAP.md](ROADMAP.md).

Maintainers: [publishing binary releases](docs/RELEASING.md).
