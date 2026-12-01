package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type linuxRoute struct {
	Dst     string `json:"dst"`
	Dev     string `json:"dev"`
	Gateway string `json:"gateway"`
}

func routes() ([]linuxRoute, error) {
	out, err := exec.Command("ip", "-j", "-4", "route", "show", "table", "all").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("read Linux routes: %w: %s", err, strings.TrimSpace(string(out)))
	}
	var rs []linuxRoute
	if err := json.Unmarshal(out, &rs); err != nil {
		return nil, err
	}
	return rs, nil
}

func checkNetAdmin() error {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return fmt.Errorf("cannot check CAP_NET_ADMIN: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			break
		}
		caps, err := strconv.ParseUint(fields[1], 16, 64)
		if err != nil {
			break
		}
		if caps&(1<<12) == 0 {
			return fmt.Errorf("CAP_NET_ADMIN is missing; Ligolo proxy cannot create its TUN/route (run with suitable privilege)")
		}
		return nil
	}
	return fmt.Errorf("could not read effective capabilities from /proc/self/status")
}

func checkRouteConflict(subnet string) error {
	rs, err := routes()
	if err != nil {
		return err
	}
	return routeConflict(rs, subnet)
}

func routeConflict(rs []linuxRoute, subnet string) error {
	_, wanted, err := net.ParseCIDR(subnet)
	if err != nil {
		return err
	}
	for _, r := range rs {
		if r.Dst == "default" || r.Dst == "" {
			continue
		}
		_, existing, err := net.ParseCIDR(r.Dst)
		if err != nil {
			ip := net.ParseIP(r.Dst)
			if ip == nil {
				continue
			}
			_, existing, _ = net.ParseCIDR(ip.String() + "/32")
		}
		if existing != nil && cidrOverlap(wanted, existing) {
			return fmt.Errorf("route conflict: %s already uses %s; RouteDoctor will not override it", r.Dst, r.Dev)
		}
	}
	return nil
}

func cidrOverlap(a, b *net.IPNet) bool { return a.Contains(b.IP) || b.Contains(a.IP) }

func routeDev(target string) (string, error) {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = target
	}
	if net.ParseIP(host) == nil {
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return "", fmt.Errorf("cannot resolve %s: %v", host, err)
		}
		host = ips[0].String()
	}
	out, err := exec.Command("ip", "-j", "route", "get", host).Output()
	if err != nil {
		return "", fmt.Errorf("route lookup: %w", err)
	}
	var rs []linuxRoute
	if err := json.Unmarshal(out, &rs); err != nil || len(rs) == 0 {
		return "", fmt.Errorf("route lookup returned no route")
	}
	return rs[0].Dev, nil
}

func waitRouteDev(target, expected string, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	var lastDev string
	var lastErr error
	for time.Now().Before(deadline) {
		lastDev, lastErr = routeDev(target)
		if lastErr == nil && lastDev == expected {
			return lastDev, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	if lastErr != nil {
		return lastDev, lastErr
	}
	return lastDev, nil
}

func tcpProbe(target string, timeout time.Duration) string {
	c, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		return "failed: " + err.Error()
	}
	_ = c.Close()
	return "reachable"
}

func socksProbe(proxy, target string, timeout time.Duration) string {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return "invalid target: " + err.Error()
	}
	port, err := net.LookupPort("tcp", portText)
	if err != nil {
		return "invalid port: " + err.Error()
	}
	c, err := net.DialTimeout("tcp", proxy, timeout)
	if err != nil {
		return "SOCKS listener unreachable: " + err.Error()
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return "SOCKS greeting failed: " + err.Error()
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || buf[0] != 5 || buf[1] != 0 {
		return "SOCKS authentication failed"
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 1)
			req = append(req, v4...)
		} else {
			req = append(req, 4)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return "target hostname too long"
		}
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(port))
	req = append(req, portBytes...)
	if _, err := c.Write(req); err != nil {
		return "SOCKS connect failed: " + err.Error()
	}
	resp := make([]byte, 4)
	if _, err := io.ReadFull(c, resp); err != nil {
		return "SOCKS response failed: " + err.Error()
	}
	if resp[0] != 5 {
		return "invalid SOCKS response"
	}
	if resp[1] != 0 {
		return fmt.Sprintf("SOCKS exit could not reach target (code %d)", resp[1])
	}
	return "reachable through SOCKS"
}

func printAttackDiagnosis(o options, p *managedProcess, status *peerStatus) {
	if o.backend == "chisel" {
		addr := net.JoinHostPort("127.0.0.1", fmt.Sprint(o.socksPort))
		if err := waitTCP(addr, 8*time.Second); err != nil {
			fmt.Printf("[FAIL] Chisel client connected, but reverse SOCKS listener %s is absent. Check server --reverse, client remote, port conflict, and logs.\n[log] %s\n", addr, p.logs.tail())
			return
		}
		fmt.Printf("[OK] reverse SOCKS listening at %s\n", addr)
		if o.probe != "" {
			result := socksProbe(addr, o.probe, 5*time.Second)
			if strings.HasPrefix(result, "reachable") {
				fmt.Printf("[OK] %s: %s\n", o.probe, result)
			} else {
				fmt.Printf("[FAIL] %s: %s; pivot direct probe: %s\n", o.probe, result, status.DirectProbe)
			}
		} else {
			fmt.Println("[INFO] no --probe set; destination reachability is unverified")
		}
		return
	}
	if err := waitLog(p, "starting tunnel", 10*time.Second); err != nil {
		fmt.Printf("[FAIL] Ligolo agent connected but autobind did not start. Check agent ID against configured MACs. Log: %s\n", p.logs.tail())
		return
	}
	fmt.Println("[OK] Ligolo agent joined and autobind started")
	dev, err := waitRouteDev(o.subnetIP(), o.tunName, 8*time.Second)
	if err != nil {
		fmt.Printf("[FAIL] route lookup: %v\n", err)
		return
	}
	if dev != o.tunName {
		fmt.Printf("[FAIL] route to %s uses %s, expected %s; check route conflict or Ligolo route creation.\n", o.subnet, dev, o.tunName)
		return
	}
	fmt.Printf("[OK] route to %s uses %s\n", o.subnet, dev)
	if o.probe != "" {
		result := tcpProbe(o.probe, 5*time.Second)
		if result == "reachable" {
			fmt.Printf("[OK] %s reachable through %s\n", o.probe, o.tunName)
		} else {
			fmt.Printf("[FAIL] %s via %s: %s; pivot direct probe: %s\n", o.probe, o.tunName, result, status.DirectProbe)
		}
	} else {
		fmt.Println("[INFO] no --probe set; destination reachability is unverified")
	}
}

func (o options) subnetIP() string {
	ip, _, err := net.ParseCIDR(o.subnet)
	if err != nil {
		return o.subnet
	}
	return ip.String()
}
