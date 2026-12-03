# RouteDoctor

RouteDoctor is a TCP pivot tool written in Rust. It connects an attack machine to a pivot host over TLS. On the attack machine, a local SOCKS5 proxy sends TCP connections through the pivot. Both roles use the same executable and diagnose failed connections.

```text
Attack machine                                      Pivot host
RouteDoctor attack  ◀────── TLS + pairing token ──── RouteDoctor pivot
127.0.0.1:1080 SOCKS5 ─────── TCP request ─────────▶ destination
```

## Table of Contents

- [Features](#features)
- [Install](#install)
- [Usage](#usage)
  - [SOCKS5 Guide](#socks5-guide)
  - [Security](#security)
  - [Options](#options)
- [Limitations](#limitations)
- [Development](#development)

## Features

- One executable with attack and pivot roles.
- A local SOCKS5 proxy for TCP connections through one pivot host.
- TLS encryption, certificate fingerprint pinning, and token pairing.
- An optional TCP probe from the pivot and through SOCKS.
- Linux and Windows builds from the same Rust source.

## Install

### Source

Install Git, [Rust/Cargo](https://rustup.rs/), and a C compiler. The builds have been tested with Rust 1.99.1.

```sh
git clone https://github.com/imammbgn/RouteDoctor.git routedoctor
cd routedoctor
sh scripts/build.sh linux
./routedoctor --version
```

The Linux build creates `./routedoctor` and a copy in `dist/`: `routedoctor-linux-amd64` or `routedoctor-linux-arm64` for 64-bit little-endian builds. Other ELF targets include their machine number, class, and byte order in the artifact name.

For a Windows x64 pivot, install MinGW-w64 on the Linux build machine and run:

```sh
rustup target add x86_64-pc-windows-gnu
sh scripts/build.sh windows
```

Upload `dist/routedoctor.exe` to the pivot host. Run `sh scripts/build.sh all` to build for both platforms. Check the [releases page](https://github.com/imammbgn/RouteDoctor/releases) for published downloads.

## Usage

```text
routedoctor attack --advertise ATTACK_IP [--listen HOST:8787] [--socks-port 1080] [--probe HOST:PORT] [--color auto|always|never]
routedoctor pivot --connect ATTACK_IP:8787 --token TOKEN --fingerprint SHA256 [--color auto|always|never]
```

For usage, run `routedoctor --help`, `routedoctor attack --help`, or `routedoctor pivot --help`. Use `--version` to check the binary version.

### SOCKS5 Guide

1. Start the attack role with an address the pivot can reach:

   ```sh
   ./routedoctor attack --advertise 192.0.2.10 --probe 10.20.0.5:80
   ```

2. The attack role prints a command for the pivot. Run it on the pivot host. On Windows, use the command beginning with `.\routedoctor.exe pivot`. The pivot needs outbound TCP access to port **8787** on the attack machine by default.

3. Point a SOCKS-aware application at `127.0.0.1:1080` on the attack machine:

   ```sh
   curl --socks5-hostname 127.0.0.1:1080 http://10.20.0.5:80/
   ```

`--probe` is optional. It checks whether one TCP destination is reachable from the pivot and through SOCKS. Without it, RouteDoctor does not check the destination.

Use the same Rust build on both hosts, and keep the attack `--advertise` address identical to the pivot `--connect` address. Each time you restart the attack role, use the new token and fingerprint it prints. You can omit the `pivot` command when you supply `--connect`.

### Security

The attack role creates a temporary TLS certificate and pairing token. The pivot checks the certificate fingerprint and sends the token to pair. Each SOCKS connection uses a separate authenticated TLS data connection.

The pairing command contains the token. On shared hosts, protect terminal output and shell history: depending on system permissions, other local users may also be able to read process arguments. The SOCKS listener binds to loopback without authentication. Other local users who can connect to it can use the pivot while the session is active.

### Options

Attack:

| Option | Description |
| --- | --- |
| `--advertise HOST` | Attack IP or DNS name reachable from the pivot. Required. |
| `--listen HOST:PORT` | Control listener address. Default: `0.0.0.0:8787`. |
| `--socks-port PORT` | Local SOCKS port. Default: `1080`. |
| `--probe HOST:PORT` | TCP destination to test. Optional. |

Pivot:

| Option | Description |
| --- | --- |
| `--connect HOST:PORT` | Attack address printed in the pairing command. |
| `--token TOKEN` | Pairing token printed by the attack role. |
| `--fingerprint SHA256` | Certificate fingerprint printed by the attack role. |

Both roles accept `--color auto|always|never`. Set `NO_COLOR` to disable colors. To hide the artwork in attack mode, set `ROUTEDOCTOR_NO_BANNER=1`; pivot mode never shows it. The artwork and renderer are in [doctor-identity](doctor-identity/README.md).

Press **Ctrl-C** to stop a session.

## Limitations

- SOCKS5 TCP CONNECT only. UDP, TUN interfaces, and OS routes are not implemented.
- One pivot per attack process; multi-hop and multiple pivot sessions are not implemented.
- No automatic reconnect or heartbeat yet. Existing TCP streams can fail when the control connection is lost.
- A successful TCP probe does not verify an application protocol or other destinations.
- Mixed Go/Rust sessions have not been integration-tested.

See [ROADMAP.md](ROADMAP.md) for planned work.

## Development

```sh
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --release
python3 scripts/test-build.py
python3 scripts/lab-smoke.py --binary ./routedoctor
```

Run the smoke test with a built binary on a host that permits loopback sockets. The release workflow is described in [publishing releases](docs/RELEASING.md).
