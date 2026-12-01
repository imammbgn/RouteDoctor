package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

type message struct {
	Type   string      `json:"type"`
	Token  string      `json:"token,omitempty"`
	Info   *peerInfo   `json:"info,omitempty"`
	Job    *job        `json:"job,omitempty"`
	Status *peerStatus `json:"status,omitempty"`
}

type peerInfo struct {
	Hostname string   `json:"hostname"`
	OS       string   `json:"os"`
	MACs     []string `json:"macs"`
	Networks []string `json:"networks"`
}

type job struct {
	Backend     string `json:"backend"`
	Connect     string `json:"connect"`
	Fingerprint string `json:"fingerprint,omitempty"`
	BackendAuth string `json:"backend_auth,omitempty"`
	Probe       string `json:"probe,omitempty"`
	SocksPort   int    `json:"socks_port,omitempty"`
}

type peerStatus struct {
	Started     bool   `json:"started"`
	DirectProbe string `json:"direct_probe,omitempty"`
	Error       string `json:"error,omitempty"`
}

func newCertificate() (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "RouteDoctor ephemeral control"},
		NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "RouteDoctor ephemeral control"},
		NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	sum := sha256.Sum256(der)
	return cert, strings.ToUpper(hex.EncodeToString(sum[:])), nil
}

func randomToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func runAttack(ctx context.Context, o options) error {
	if err := preflightAttack(o); err != nil {
		return err
	}
	cert, fp, err := newCertificate()
	if err != nil {
		return err
	}
	token := o.token
	if token == "" {
		token, err = randomToken()
		if err != nil {
			return err
		}
	}
	ln, err := tls.Listen("tcp", o.listen, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		return fmt.Errorf("control listener: %w", err)
	}
	defer ln.Close()
	_, controlPort, _ := net.SplitHostPort(ln.Addr().String())
	fmt.Printf("[control] listening on %s\n", ln.Addr())
	fmt.Printf("[pivot] routedoctor pivot --connect %s --token %s --fingerprint %s\n", net.JoinHostPort(o.advertise, controlPort), token, fp)
	fmt.Println("[control] waiting for pivot host...")
	go func() { <-ctx.Done(); _ = ln.Close() }()
	conn, err := ln.Accept()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	defer conn.Close()
	go func() { <-ctx.Done(); _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	enc, dec := json.NewEncoder(conn), json.NewDecoder(conn)
	var hello message
	if err := dec.Decode(&hello); err != nil {
		return fmt.Errorf("control handshake: %w", err)
	}
	if hello.Type != "hello" || subtle.ConstantTimeCompare([]byte(hello.Token), []byte(token)) != 1 || hello.Info == nil {
		return fmt.Errorf("pivot pairing rejected: token or message invalid")
	}
	_ = conn.SetDeadline(time.Time{})
	info := hello.Info
	fmt.Printf("[pivot] paired: %s (%s), networks: %s\n", info.Hostname, info.OS, strings.Join(info.Networks, ", "))
	if o.backend == "ligolo" {
		peerHost, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		_, dest, _ := net.ParseCIDR(o.subnet)
		if peerIP := net.ParseIP(peerHost); peerIP != nil && dest.Contains(peerIP) {
			return fmt.Errorf("pivot control IP %s is inside routed subnet %s; routing it through itself would break the control connection", peerHost, o.subnet)
		}
	}
	if err := enc.Encode(message{Type: "accepted"}); err != nil {
		return err
	}
	backend, err := startAttackBackend(o, *info, token)
	if err != nil {
		_ = enc.Encode(message{Type: "error", Status: &peerStatus{Error: err.Error()}})
		return err
	}
	defer backend.stop()
	j := &job{Backend: o.backend, Connect: net.JoinHostPort(o.advertise, fmt.Sprint(o.backendPort)), Probe: o.probe, SocksPort: o.socksPort, Fingerprint: backend.fingerprint}
	if o.backend == "chisel" {
		j.BackendAuth = "routedoctor:" + token
	}
	if err := enc.Encode(message{Type: "job", Job: j}); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(35 * time.Second))
	var reply message
	if err := dec.Decode(&reply); err != nil {
		return fmt.Errorf("pivot did not report backend startup: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	if reply.Status == nil || !reply.Status.Started {
		return fmt.Errorf("pivot backend failed: %s", statusError(reply.Status))
	}
	fmt.Println("[pivot] backend process started")
	if o.probe != "" {
		fmt.Printf("[pivot] direct destination probe: %s\n", reply.Status.DirectProbe)
	}
	printAttackDiagnosis(o, backend, reply.Status)
	fmt.Println("[control] monitoring; press Ctrl-C to stop and clean up")
	for {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		var m message
		err := dec.Decode(&m)
		if ctx.Err() != nil {
			return nil
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			if backend.exited() {
				return fmt.Errorf("%s process exited: %s", o.backend, backend.logs.tail())
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("pivot control connection closed: %w", err)
		}
	}
}

func runPivot(ctx context.Context, o options) error {
	info, err := localInfo()
	if err != nil {
		return err
	}
	want, err := hex.DecodeString(strings.ReplaceAll(o.fingerprint, ":", ""))
	if err != nil || len(want) != sha256.Size {
		return fmt.Errorf("invalid control fingerprint: expected SHA-256 hex")
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 8 * time.Second}, "tcp", o.connect, &tls.Config{
		InsecureSkipVerify: true, // Exact certificate pin is verified below.
		MinVersion:         tls.VersionTLS12,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return fmt.Errorf("attack control certificate missing")
			}
			sum := sha256.Sum256(raw[0])
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return fmt.Errorf("attack control fingerprint mismatch")
			}
			return nil
		},
	})
	if err != nil {
		return fmt.Errorf("control connection to %s: %w", o.connect, err)
	}
	defer conn.Close()
	enc, dec := json.NewEncoder(conn), json.NewDecoder(conn)
	if err := enc.Encode(message{Type: "hello", Token: o.token, Info: &info}); err != nil {
		return err
	}
	var ack message
	if err := dec.Decode(&ack); err != nil {
		return err
	}
	if ack.Type != "accepted" {
		return fmt.Errorf("attack machine rejected pairing")
	}
	var task message
	if err := dec.Decode(&task); err != nil {
		return err
	}
	if task.Type == "error" {
		return fmt.Errorf("attack preflight failed: %s", statusError(task.Status))
	}
	if task.Type != "job" || task.Job == nil {
		return fmt.Errorf("invalid job from attack machine")
	}
	fmt.Printf("[control] paired with attack machine; backend=%s, connect=%s\n", task.Job.Backend, task.Job.Connect)
	backend, err := startPivotBackend(o, *task.Job)
	if err != nil {
		_ = enc.Encode(message{Type: "status", Status: &peerStatus{Error: err.Error()}})
		return err
	}
	defer backend.stop()
	status := &peerStatus{Started: true}
	if task.Job.Probe != "" {
		status.DirectProbe = tcpProbe(task.Job.Probe, 4*time.Second)
	}
	if err := enc.Encode(message{Type: "status", Status: status}); err != nil {
		return err
	}
	fmt.Println("[pivot] running; press Ctrl-C to stop")
	go func() { <-ctx.Done(); _ = conn.Close() }()
	for {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		var m message
		err := dec.Decode(&m)
		if ctx.Err() != nil {
			return nil
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			if backend.exited() {
				return fmt.Errorf("%s process exited: %s", task.Job.Backend, backend.logs.tail())
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("attack control connection closed: %w", err)
		}
	}
}

func statusError(s *peerStatus) string {
	if s == nil {
		return "no status"
	}
	return s.Error
}

func localInfo() (peerInfo, error) {
	host, _ := os.Hostname()
	info := peerInfo{Hostname: host, OS: runtimeName()}
	ifs, err := net.Interfaces()
	if err != nil {
		return info, err
	}
	seen := map[string]bool{}
	for _, ni := range ifs {
		if ni.Flags&net.FlagLoopback != 0 || ni.Flags&net.FlagUp == 0 {
			continue
		}
		if len(ni.HardwareAddr) > 0 {
			mac := strings.ReplaceAll(strings.ToLower(ni.HardwareAddr.String()), ":", "")
			if !seen[mac] {
				info.MACs = append(info.MACs, mac)
				seen[mac] = true
			}
		}
		addrs, _ := ni.Addrs()
		for _, a := range addrs {
			info.Networks = append(info.Networks, ni.Name+":"+a.String())
		}
	}
	return info, nil
}
