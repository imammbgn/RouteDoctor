package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type safeLog struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (l *safeLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.data.Write(p)
}
func (l *safeLog) text() string { l.mu.Lock(); defer l.mu.Unlock(); return l.data.String() }
func (l *safeLog) tail() string {
	s := l.text()
	if len(s) > 1200 {
		s = s[len(s)-1200:]
	}
	return strings.TrimSpace(s)
}
func (l *safeLog) contains(s string) bool {
	return strings.Contains(strings.ToLower(l.text()), strings.ToLower(s))
}

type managedProcess struct {
	cmd         *exec.Cmd
	logs        *safeLog
	done        chan error
	exitedFlag  atomic.Bool
	fingerprint string
	tempDir     string
}

func launch(path string, dir string, args ...string) (*managedProcess, error) {
	abs, err := exec.LookPath(path)
	if err != nil {
		return nil, fmt.Errorf("binary %q not found: %w", path, err)
	}
	cmd := exec.Command(abs, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	logs := &safeLog{}
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &managedProcess{cmd: cmd, logs: logs, done: make(chan error, 1)}
	go func() { err := cmd.Wait(); p.exitedFlag.Store(true); p.done <- err }()
	return p, nil
}

func (p *managedProcess) exited() bool { return p.exitedFlag.Load() }

func (p *managedProcess) stop() {
	if p == nil {
		return
	}
	if !p.exited() {
		_ = p.cmd.Process.Signal(os.Interrupt)
	}
	select {
	case <-p.done:
	case <-time.After(2 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
	if p.tempDir != "" {
		_ = os.RemoveAll(p.tempDir)
	}
}

func runtimeName() string { return runtime.GOOS + "/" + runtime.GOARCH }

func preflightAttack(o options) error {
	if runtime.GOOS != "linux" && o.backend == "ligolo" {
		return fmt.Errorf("Ligolo automatic route mode currently supports Linux attack machines only")
	}
	if o.backend == "ligolo" {
		if _, err := resolveLigolo(o.proxyPath, true); err != nil {
			return err
		}
		if _, err := net.InterfaceByName(o.tunName); err == nil {
			return fmt.Errorf("TUN/interface name %s already exists; choose a different --tun", o.tunName)
		}
		if err := checkRouteConflict(o.subnet); err != nil {
			return err
		}
		if _, err := os.Stat("/dev/net/tun"); err != nil {
			return fmt.Errorf("TUN unavailable at /dev/net/tun: %w", err)
		}
		if err := checkNetAdmin(); err != nil {
			return err
		}
	} else {
		if _, err := exec.LookPath(o.chiselPath); err != nil {
			return fmt.Errorf("Chisel not found: %w", err)
		}
	}
	return nil
}

func startAttackBackend(o options, info peerInfo, token string) (*managedProcess, error) {
	if o.backend == "chisel" {
		p, err := launch(o.chiselPath, "", "server", "--reverse", "--auth", "routedoctor:"+token, "--port", fmt.Sprint(o.backendPort))
		if err != nil {
			return nil, fmt.Errorf("Chisel server startup: %w", err)
		}
		if err := waitTCP(net.JoinHostPort("127.0.0.1", fmt.Sprint(o.backendPort)), 8*time.Second); err != nil {
			p.stop()
			return nil, fmt.Errorf("Chisel listener not ready: %w; log: %s", err, p.logs.tail())
		}
		if p.exited() {
			p.stop()
			return nil, fmt.Errorf("Chisel server exited during startup: %s", p.logs.tail())
		}
		if err := waitLog(p, "fingerprint", 3*time.Second); err != nil {
			p.stop()
			return nil, fmt.Errorf("Chisel server fingerprint unavailable: %w; log: %s", err, p.logs.tail())
		}
		p.fingerprint = chiselFingerprint(p.logs.text())
		if p.fingerprint == "" {
			p.stop()
			return nil, fmt.Errorf("cannot parse Chisel server fingerprint: %s", p.logs.tail())
		}
		fmt.Printf("[chisel] server listening on port %d; reverse SOCKS will use 127.0.0.1:%d\n", o.backendPort, o.socksPort)
		return p, nil
	}
	if len(info.MACs) == 0 {
		return nil, fmt.Errorf("pivot reported no usable MAC address; Ligolo autobind cannot be configured")
	}
	tmp, err := os.MkdirTemp("", "routedoctor-ligolo-")
	if err != nil {
		return nil, err
	}
	config := ligoloConfig(info.MACs, o.tunName, o.subnet)
	if err := os.WriteFile(filepath.Join(tmp, "ligolo-ng.yaml"), []byte(config), 0600); err != nil {
		_ = os.RemoveAll(tmp)
		return nil, err
	}
	args := []string{"-daemon", "-selfcert", "-laddr", net.JoinHostPort("0.0.0.0", fmt.Sprint(o.backendPort)), "-config", filepath.Join(tmp, "ligolo-ng.yaml"), "-selfcert-cache", tmp}
	proxyPath, err := resolveLigolo(o.proxyPath, true)
	if err != nil {
		_ = os.RemoveAll(tmp)
		return nil, err
	}
	p, err := launch(proxyPath, tmp, args...)
	if err != nil {
		_ = os.RemoveAll(tmp)
		return nil, fmt.Errorf("Ligolo proxy startup: %w", err)
	}
	p.tempDir = tmp
	addr := net.JoinHostPort("127.0.0.1", fmt.Sprint(o.backendPort))
	if err := waitTCP(addr, 8*time.Second); err != nil {
		p.stop()
		return nil, fmt.Errorf("Ligolo listener not ready: %w; log: %s", err, p.logs.tail())
	}
	if p.exited() {
		p.stop()
		return nil, fmt.Errorf("Ligolo proxy exited during startup: %s", p.logs.tail())
	}
	fp, err := tlsFingerprint(addr)
	if err != nil {
		p.stop()
		return nil, fmt.Errorf("Ligolo TLS fingerprint unavailable: %w; log: %s", err, p.logs.tail())
	}
	p.fingerprint = fp
	fmt.Printf("[ligolo] proxy listening on port %d; TUN=%s; route=%s\n", o.backendPort, o.tunName, o.subnet)
	return p, nil
}

func startPivotBackend(o options, j job) (*managedProcess, error) {
	if j.Backend == "ligolo" {
		agentPath, err := resolveLigolo(o.agentPath, false)
		if err != nil {
			return nil, err
		}
		if len(j.Fingerprint) != 64 {
			return nil, fmt.Errorf("Ligolo certificate fingerprint missing")
		}
		p, err := launch(agentPath, "", "-connect", j.Connect, "-accept-fingerprint", j.Fingerprint, "-retry")
		if err != nil {
			return nil, fmt.Errorf("Ligolo agent startup: %w", err)
		}
		if err := waitLog(p, "connection established", 10*time.Second); err != nil {
			p.stop()
			return nil, fmt.Errorf("Ligolo agent did not connect: %w; log: %s", err, p.logs.tail())
		}
		return p, nil
	}
	if j.Backend == "chisel" {
		if _, err := exec.LookPath(o.chiselPath); err != nil {
			return nil, fmt.Errorf("Chisel not found: %w", err)
		}
		if j.Fingerprint == "" {
			return nil, fmt.Errorf("Chisel server fingerprint missing")
		}
		if j.BackendAuth == "" {
			return nil, fmt.Errorf("Chisel backend authentication missing")
		}
		p, err := launch(o.chiselPath, "", "client", "--fingerprint", j.Fingerprint, "--auth", j.BackendAuth, j.Connect, fmt.Sprintf("R:127.0.0.1:%d:socks", j.SocksPort))
		if err != nil {
			return nil, fmt.Errorf("Chisel client startup: %w", err)
		}
		if err := waitLog(p, "client: Connected (", 10*time.Second); err != nil {
			p.stop()
			return nil, fmt.Errorf("Chisel client did not connect: %w; log: %s", err, p.logs.tail())
		}
		return p, nil
	}
	return nil, fmt.Errorf("unknown backend %q", j.Backend)
}

func ligoloConfig(macs []string, tun, subnet string) string {
	var b strings.Builder
	b.WriteString("agent:\n")
	for _, mac := range macs {
		if mac == "" {
			continue
		}
		fmt.Fprintf(&b, "  %q:\n    autobind: true\n    interface: %s\n", mac, tun)
	}
	fmt.Fprintf(&b, "interface:\n  %s:\n    routes:\n      - %s\nweb:\n  enabled: false\n", tun, subnet)
	return b.String()
}

func waitLog(p *managedProcess, needle string, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if p.logs.contains(needle) {
			return nil
		}
		if p.exited() {
			return fmt.Errorf("process exited")
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %q", needle)
}

func waitTCP(addr string, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("timeout connecting to %s", addr)
}

func tlsFingerprint(addr string) (string, error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err != nil {
		return "", err
	}
	defer c.Close()
	state := c.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return "", fmt.Errorf("no certificate")
	}
	sum := sha256.Sum256(state.PeerCertificates[0].Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:])), nil
}

func chiselFingerprint(log string) string {
	for _, line := range strings.Split(log, "\n") {
		if i := strings.Index(line, "Fingerprint "); i >= 0 {
			return strings.TrimSpace(strings.Trim(line[i+len("Fingerprint "):], "\r\n"))
		}
	}
	return ""
}

func resolveLigolo(path string, proxy bool) (string, error) {
	candidates := []string{path}
	if path == "ligolo-proxy" || path == "ligolo-agent" {
		candidates = append(candidates, "/usr/bin/"+path)
	}
	for _, candidate := range candidates {
		abs, err := exec.LookPath(candidate)
		if err != nil {
			continue
		}
		if !proxy {
			out, _ := exec.Command(abs, "-version").CombinedOutput()
			if ligoloAgentCompatible(string(out)) {
				return abs, nil
			}
			continue
		}
		out, _ := exec.Command(abs, "-h").CombinedOutput()
		if strings.Contains(string(out), "-daemon") && strings.Contains(string(out), "-config") {
			return abs, nil
		}
	}
	if proxy {
		return "", fmt.Errorf("Ligolo proxy >=0.8 with -daemon and -config is required; set --proxy to a compatible binary")
	}
	return "", fmt.Errorf("Ligolo agent >=0.8 not found: set --agent to a compatible binary")
}

func ligoloAgentCompatible(versionOutput string) bool {
	fields := strings.Fields(versionOutput)
	for i, field := range fields {
		if field != "Ligolo-ng" || i+1 >= len(fields) {
			continue
		}
		v := strings.TrimPrefix(fields[i+1], "v")
		if v == "dev" {
			return true
		}
		parts := strings.Split(v, ".")
		if len(parts) < 2 {
			return false
		}
		major, err1 := strconv.Atoi(parts[0])
		minor, err2 := strconv.Atoi(parts[1])
		return err1 == nil && err2 == nil && (major > 0 || minor >= 8)
	}
	return false
}

var _ io.Writer = (*safeLog)(nil)
