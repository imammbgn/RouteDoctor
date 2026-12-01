# RouteDoctor

RouteDoctor is a two-host CLI for authorized pivot setup and layered diagnosis. The same RouteDoctor binary runs on the attack machine and the pivot host. It starts an installed Ligolo-ng or Chisel binary, checks the control and data paths, and reports where setup stopped.

**Status:** early Linux MVP. Ligolo-ng uses a TUN interface and a route; Chisel provides reverse SOCKS on the attack machine. Chisel mode does not install a system route.

## Requirements

- Go 1.26 to build RouteDoctor (`go build -o routedoctor .`). The resulting binary has no third-party Go dependencies.
- Ligolo-ng proxy **0.8 or newer** on the attack machine and a compatible Ligolo-ng agent on the pivot host. RouteDoctor uses `-daemon`, `-config`, and Ligolo-ng autobind.
- For Ligolo mode, Linux on the attack machine, `/dev/net/tun`, and permission to create a TUN interface and route (typically root or `CAP_NET_ADMIN`). The pivot-side Ligolo agent does not require elevated privileges.
- Or Chisel on both machines for reverse SOCKS mode.
- The pivot host must be able to reach the attack machine's **control** and **backend** listener ports.

RouteDoctor does not download binaries or request elevated privileges. Point `--proxy`, `--agent`, or `--chisel` at existing binaries. On Kali, it can find a compatible Ligolo proxy under `/usr/bin` if an older copy in `PATH` lacks autobind support.

## Ligolo-ng quick start

On the attack machine:

```sh
./routedoctor attack --backend ligolo --advertise 192.0.2.10 \
  --subnet 10.20.0.0/24 --probe 10.20.0.5:80
```

RouteDoctor prints a `routedoctor pivot ...` command containing a one-time token and the attack control certificate fingerprint. Run that command on the pivot host. It reports its network interfaces and connects to the Ligolo proxy. RouteDoctor creates a temporary Ligolo config with autobind, checks the route, and tries the TCP probe.

`--subnet` must be an authorized network reachable from the pivot. `--probe` must be an IP and TCP port inside that subnet. If omitted, RouteDoctor can verify the route but cannot claim end-to-end reachability.

## Chisel quick start

On the attack machine:

```sh
./routedoctor attack --backend chisel --advertise 192.0.2.10 \
  --backend-port 11601 --socks-port 1080 --probe 10.20.0.5:80
```

Run the printed pivot command on the pivot host. RouteDoctor starts Chisel with reverse SOCKS and pins the Chisel server fingerprint. On success, SOCKS is available at `127.0.0.1:1080` on the attack machine. Applications must use that SOCKS endpoint. RouteDoctor's end-to-end probe checks that the SOCKS exit can reach `--probe`.

## What is checked

1. Backend executable and, for Ligolo, TUN presence and existing route conflicts.
2. Control TLS certificate pin and one-time pairing token.
3. Backend listener and its certificate/fingerprint.
4. Pivot backend connection and Ligolo autobind or Chisel reverse SOCKS listener.
5. Attack-machine route selection (Ligolo) or SOCKS connect (Chisel).
6. Direct TCP reachability from pivot and tunneled TCP reachability from attack machine, if `--probe` is set.

The direct and tunneled probes are compared to distinguish a target-side failure from a tunnel or route failure. RouteDoctor refuses to override overlapping routes. It creates only temporary Ligolo configuration, and stopping RouteDoctor stops the child backend process.

## Known limits

- One pivot per RouteDoctor attack process. Multi-hop orchestration is not yet implemented.
- Automatic Ligolo setup currently supports a Linux attack machine. Chisel works wherever its executable and RouteDoctor run, but RouteDoctor's route diagnostics use Linux `ip`.
- RouteDoctor depends on the Ligolo agent's default MAC-based session ID for autobind. If the Ligolo log shows `Agent joined` without `Starting autobind`, compare the reported session ID with the generated config. This remains a version-sensitive integration point.
- A reachable control listener is not proof that the backend port is reachable from pivot; the pivot log identifies backend connection failures.
- A successful TCP probe only proves that one IP and port was reachable at that moment.

## Development

```sh
go test ./...
go build -o routedoctor .
```

The tool was designed against the [Ligolo-ng configuration and autobind documentation](https://docs.ligolo.ng/Config-File/) and the [Chisel reverse SOCKS documentation](https://github.com/jpillora/chisel). A two-machine integration test is required before using a new backend version in an engagement.
