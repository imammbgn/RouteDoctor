# RouteDoctor

**Set up a pivot. See exactly where it breaks.**

RouteDoctor runs on both sides of a pivot: your attack machine and a host that can reach the destination network. It starts an installed [Ligolo-ng](https://github.com/nicocha30/ligolo-ng) or [Chisel](https://github.com/jpillora/chisel) binary, pairs the two hosts, and checks each stage from the listener to the destination. When a stage fails, it reports the failing layer instead of leaving you with an unexplained timeout.

> [!IMPORTANT]
> **Project status: early prototype.** Build and unit tests pass. A two-host network test has not been completed yet. Test it in an authorized lab before relying on it during an engagement.

[Quick start](#quick-start) · [Diagnostics](#what-routedoctor-diagnoses) · [Requirements](#requirements-and-behavior) · [Current limits](#current-limits)

## At a glance

| Mode | What you get on the attack machine | Backend |
| --- | --- | --- |
| **Ligolo-ng** | A TUN interface and a route to one selected subnet | Ligolo-ng proxy + agent, with autobind |
| **Chisel** | A local reverse SOCKS endpoint at `127.0.0.1:1080` by default | Chisel server + client |

Both modes use the same RouteDoctor binary in `attack` and `pivot` roles. RouteDoctor does not implement its own tunnel protocol.

```text
                      control: TLS + one-time token
  ATTACK MACHINE  ◀────────────────────────────────▶  PIVOT HOST
  routedoctor attack                               routedoctor pivot
  Ligolo proxy / Chisel server                     Ligolo agent / Chisel client
          │                                                │
          └──── TUN route or reverse SOCKS ────────────────┘──▶ destination
```

## Quick start

### 1. Build and copy RouteDoctor to both hosts

From this repository:

```sh
go build -o routedoctor .
```

Build separately for each host architecture if needed. RouteDoctor requires Go **1.26** to build and has no third-party Go dependencies. Install the chosen backend binary on both hosts; RouteDoctor does not download it.

### 2. Start the attack-machine role

Choose **one** backend. Replace the example IPs and port with addresses in your authorized lab.

**Ligolo-ng — route a subnet through the pivot**

```sh
sudo ./routedoctor attack \
  --backend ligolo \
  --advertise 192.0.2.10 \
  --subnet 10.20.0.0/24 \
  --probe 10.20.0.5:80
```

`--advertise` is the attack-machine address reachable from the pivot. `--subnet` is the network behind the pivot. `--probe` is an authorized TCP service inside that subnet; it lets RouteDoctor verify more than just the route.

**Chisel — open reverse SOCKS on the attack machine**

```sh
./routedoctor attack \
  --backend chisel \
  --advertise 192.0.2.10 \
  --probe 10.20.0.5:80
```

Chisel mode does **not** create an OS route. Applications must use the SOCKS endpoint shown by RouteDoctor.

### 3. Run the printed command on the pivot host

The attack-machine terminal prints a `routedoctor pivot ...` command with the control address, one-time pairing token, and TLS certificate fingerprint. Copy that command to the pivot host. RouteDoctor then starts the backend there and reports the result on both terminals.

The control listener uses port **8787** by default; the backend listener uses **11601**. Both must be reachable from the pivot. Chisel's SOCKS listener is local to the attack machine on **127.0.0.1:1080** by default.

### 4. Read the result

Illustrative Chisel output:

```text
[pivot] paired: pivot-01 (linux/amd64), networks: eth0:10.20.0.10/24
[chisel] server listening on port 11601; reverse SOCKS will use 127.0.0.1:1080
[pivot] backend process started
[pivot] direct destination probe: reachable
[OK] reverse SOCKS listening at 127.0.0.1:1080
[OK] 10.20.0.5:80: reachable through SOCKS
```

Press **Ctrl-C** on either host to stop RouteDoctor and its child backend process. RouteDoctor stores Ligolo-ng's generated configuration in a temporary directory and removes it when the process stops normally.

## What RouteDoctor diagnoses

RouteDoctor checks the path in order. The reported result belongs to a specific layer:

| Layer | Check | Example failure |
| --- | --- | --- |
| **Local prerequisites** | Backend binary, Ligolo TUN device and `CAP_NET_ADMIN`, existing route overlap | `TUN unavailable at /dev/net/tun` |
| **Control connection** | TLS certificate pin and one-time token | Fingerprint mismatch or control port unreachable |
| **Backend listener** | Ligolo/Chisel process starts and listens | Port already in use; backend exits during startup |
| **Backend session** | Ligolo agent joins and autobind starts, or Chisel client connects | Certificate, authentication, or backend reachability failure |
| **Traffic path** | Ligolo route selects the TUN, or Chisel SOCKS accepts a connection | Traffic takes another interface; reverse SOCKS absent |
| **Destination** | TCP probe from pivot and through tunnel | Pivot cannot reach target, or only the tunneled path fails |

For example, if Ligolo joins successfully but traffic still takes a VPN route, RouteDoctor reports the selected interface. It **does not replace an overlapping route automatically**: changing an existing route could break the operator's current connection.

`--probe` is optional. Without it, RouteDoctor can check setup and local routing, but cannot claim that a destination is reachable end to end. In Ligolo mode, the probe must be an IP and port inside `--subnet` so a direct route cannot be mistaken for a working pivot.

### Common failures

| Message or symptom | First thing to inspect |
| --- | --- |
| `TUN unavailable` or `CAP_NET_ADMIN is missing` | TUN support and privileges on the **attack machine**, where the Ligolo proxy runs |
| `route conflict` | The existing route and its interface; RouteDoctor will not replace it |
| Ligolo agent joins but autobind does not start | The agent's session ID, reported MACs, and matching Ligolo versions |
| Chisel client connects but reverse SOCKS is absent | Chisel server `--reverse`, SOCKS port availability, and backend logs |
| Pivot direct probe fails | Reachability of the destination **from the pivot host** before debugging the tunnel |
| Pivot direct probe succeeds, tunneled probe fails | Ligolo route/TUN selection or Chisel SOCKS forwarding |

## Requirements and behavior

| Component | Requirement |
| --- | --- |
| RouteDoctor | Same binary on both hosts; build with Go 1.26 |
| Ligolo-ng mode | Proxy and agent **0.8+**; Linux attack machine with `/dev/net/tun` and `CAP_NET_ADMIN` |
| Chisel mode | Chisel installed on both hosts |
| Network | Pivot can reach the attack-machine control and backend listener ports |
| Test destination | An authorized TCP IP:port for an end-to-end probe |

For Ligolo-ng, RouteDoctor uses the backend's `-daemon`, `-config`, and autobind features. It checks for an existing route before starting and refuses to override an overlapping one. The pivot-side Ligolo agent does not need elevated privileges; the attack machine needs permission to create TUN and route state. See the [Ligolo-ng configuration documentation](https://docs.ligolo.ng/Config-File/).

For Chisel, RouteDoctor starts a reverse SOCKS listener, enables authentication, and pins the server fingerprint on the client. See [Chisel's reverse SOCKS documentation](https://github.com/jpillora/chisel#reverse-socks-with-an-authfile).

Backend paths can be set with `--proxy`, `--agent`, and `--chisel`. If `ligolo-proxy` in `PATH` is too old for autobind, RouteDoctor also checks `/usr/bin/ligolo-proxy`; it applies a version gate to the Ligolo agent.

### Pairing and trust

RouteDoctor generates a temporary TLS certificate for its control listener and prints its SHA-256 fingerprint. The pivot pins that fingerprint and presents a random pairing token. Chisel mode additionally authenticates the backend client and pins Chisel's server fingerprint. Keep the printed pivot command private: it contains the pairing token. RouteDoctor does not use Ligolo's `-ignore-cert` option.

## Current limits

- **One pivot per attack process.** Multi-hop setup is not implemented.
- **Ligolo automatic route setup is Linux only** on the attack machine. Chisel does not install a system route.
- Ligolo autobind uses the agent's default MAC-based session ID. That mapping is version-sensitive; if the agent joins without autobind, RouteDoctor reports it for investigation.
- RouteDoctor verifies a **TCP** service when `--probe` is supplied. It does not validate every port or protocol in the subnet.
- A full two-host integration test is still pending. Current validation covers build, unit tests, static checks, and CLI preflight behavior.

## Development

```sh
go test ./...
go vet ./...
go build -o routedoctor .
```

The source has no vendored Ligolo-ng or Chisel code. The initial integration follows their upstream documentation; backend behavior should be retested when changing versions.
