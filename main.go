package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
)

const version = "0.1.0"

type options struct {
	role, backend, listen, advertise, connect, token, fingerprint string
	proxyPath, agentPath, chiselPath, subnet, probe, tunName      string
	backendPort, socksPort                                        int
}

func main() {
	if len(os.Args) < 2 || (os.Args[1] != "attack" && os.Args[1] != "pivot") {
		usage()
		os.Exit(2)
	}
	role := os.Args[1]
	f := flag.NewFlagSet(role, flag.ExitOnError)
	o := options{role: role}
	f.StringVar(&o.backend, "backend", "ligolo", "ligolo or chisel (attack mode)")
	f.StringVar(&o.listen, "listen", "0.0.0.0:8787", "control listener (attack mode)")
	f.StringVar(&o.advertise, "advertise", "", "attack machine IP or DNS reachable from pivot")
	f.StringVar(&o.connect, "connect", "", "attack control address host:port (pivot mode)")
	f.StringVar(&o.token, "token", "", "one-time pairing token from attack machine")
	f.StringVar(&o.fingerprint, "fingerprint", "", "control TLS fingerprint from attack machine")
	f.StringVar(&o.proxyPath, "proxy", "ligolo-proxy", "Ligolo-ng proxy executable")
	f.StringVar(&o.agentPath, "agent", "ligolo-agent", "Ligolo-ng agent executable")
	f.StringVar(&o.chiselPath, "chisel", "chisel", "Chisel executable")
	f.StringVar(&o.subnet, "subnet", "", "destination CIDR for Ligolo (attack mode)")
	f.StringVar(&o.probe, "probe", "", "authorized TCP target host:port to verify end-to-end")
	f.StringVar(&o.tunName, "tun", "rd0", "Ligolo TUN interface name")
	f.IntVar(&o.backendPort, "backend-port", 11601, "Ligolo or Chisel listener port")
	f.IntVar(&o.socksPort, "socks-port", 1080, "local reverse SOCKS port for Chisel")
	_ = f.Parse(os.Args[2:])

	if err := validate(o); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	if role == "attack" {
		err = runAttack(ctx, o)
	} else {
		err = runPivot(ctx, o)
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func validate(o options) error {
	if o.role == "attack" {
		if o.backend != "ligolo" && o.backend != "chisel" {
			return errors.New("backend must be ligolo or chisel")
		}
		if o.advertise == "" || net.ParseIP(o.advertise) == nil && !validHost(o.advertise) {
			return errors.New("set --advertise to the attack machine IP or DNS name reachable from pivot")
		}
		if o.backend == "ligolo" {
			if o.subnet == "" {
				return errors.New("Ligolo requires --subnet; choose the authorized network behind the pivot")
			}
			_, parsedSubnet, err := net.ParseCIDR(o.subnet)
			if err != nil {
				return fmt.Errorf("invalid --subnet: %w", err)
			}
			ones, _ := parsedSubnet.Mask.Size()
			if ones == 0 {
				return errors.New("a default route is not allowed; choose a specific --subnet")
			}
		}
		if o.probe != "" {
			host, _, err := net.SplitHostPort(o.probe)
			if err != nil {
				return fmt.Errorf("invalid --probe, use host:port: %w", err)
			}
			if o.backend == "ligolo" {
				ip := net.ParseIP(host)
				_, subnet, _ := net.ParseCIDR(o.subnet)
				if ip == nil || !subnet.Contains(ip) {
					return errors.New("Ligolo --probe must be an IP:port inside --subnet, so a direct route cannot be mistaken for a working tunnel")
				}
			}
		}
	} else {
		if o.connect == "" || o.token == "" || o.fingerprint == "" {
			return errors.New("pivot requires --connect, --token, and --fingerprint from attack mode")
		}
		if _, _, err := net.SplitHostPort(o.connect); err != nil {
			return fmt.Errorf("invalid --connect: %w", err)
		}
	}
	if o.backendPort < 1 || o.backendPort > 65535 || o.socksPort < 1 || o.socksPort > 65535 {
		return errors.New("ports must be between 1 and 65535")
	}
	if o.role == "attack" {
		_, controlPort, err := net.SplitHostPort(o.listen)
		if err != nil {
			return fmt.Errorf("invalid --listen: %w", err)
		}
		if controlPort == fmt.Sprint(o.backendPort) {
			return errors.New("control and backend listeners need different ports")
		}
		if o.backend == "chisel" && o.socksPort == o.backendPort {
			return errors.New("Chisel SOCKS and backend listeners need different ports")
		}
	}
	if len(o.tunName) > 15 || o.tunName == "" {
		return errors.New("--tun must be a Linux interface name of at most 15 characters")
	}
	for _, r := range o.tunName {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.') {
			return errors.New("--tun may contain only letters, digits, _, -, and .")
		}
	}
	return nil
}

func validHost(host string) bool {
	if len(host) > 253 || host == "" {
		return false
	}
	for _, r := range host {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-') {
			return false
		}
	}
	return true
}

func usage() {
	fmt.Fprintf(os.Stderr, "RouteDoctor %s — two-host pivot setup and diagnosis\n\n", version)
	fmt.Fprintln(os.Stderr, "Usage: routedoctor attack --advertise ATTACK_IP --backend ligolo --subnet CIDR --probe HOST:PORT")
	fmt.Fprintln(os.Stderr, "       routedoctor pivot --connect ATTACK_IP:8787 --token TOKEN --fingerprint SHA256")
	fmt.Fprintln(os.Stderr, "Run either role with -h for all options.")
}
