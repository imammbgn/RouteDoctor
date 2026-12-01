package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"strings"
	"testing"
)

func TestRouteConflictProtectsExistingRoutes(t *testing.T) {
	rs := []linuxRoute{{Dst: "default", Dev: "eth0"}, {Dst: "10.20.0.0/16", Dev: "tun0"}}
	if err := routeConflict(rs, "10.20.30.0/24"); err == nil || !strings.Contains(err.Error(), "tun0") {
		t.Fatalf("expected overlapping VPN route diagnosis, got %v", err)
	}
	if err := routeConflict(rs, "10.21.0.0/24"); err != nil {
		t.Fatalf("unrelated route should be accepted: %v", err)
	}
}

func TestLigoloProbeMustUseRoutedSubnet(t *testing.T) {
	o := options{role: "attack", backend: "ligolo", listen: "0.0.0.0:8787", advertise: "192.0.2.10", subnet: "10.20.0.0/24", probe: "10.21.0.5:80", tunName: "rd0", backendPort: 11601, socksPort: 1080}
	if err := validate(o); err == nil || !strings.Contains(err.Error(), "inside --subnet") {
		t.Fatalf("out-of-route probe must not count as tunnel validation: %v", err)
	}
	o.probe = "10.20.0.5:80"
	if err := validate(o); err != nil {
		t.Fatalf("in-scope probe rejected: %v", err)
	}
}

func TestEphemeralCertificateFingerprint(t *testing.T) {
	cert, fp, err := newCertificate()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.CheckSignatureFrom(parsed); err != nil {
		// A self-signed leaf is allowed without CA key usage for pinning; check raw signature instead.
		if err := parsed.CheckSignature(parsed.SignatureAlgorithm, parsed.RawTBSCertificate, parsed.Signature); err != nil {
			t.Fatal(err)
		}
	}
	sum := sha256.Sum256(cert.Certificate[0])
	if fp != strings.ToUpper(hex.EncodeToString(sum[:])) {
		t.Fatalf("fingerprint does not match certificate")
	}
}

func TestLigoloAutobindConfig(t *testing.T) {
	cfg := ligoloConfig([]string{"aabbccddeeff", "112233445566"}, "rd0", "10.20.0.0/24")
	for _, want := range []string{"\"aabbccddeeff\":", "\"112233445566\":", "autobind: true", "interface: rd0", "- 10.20.0.0/24"} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("config missing %q: %s", want, cfg)
		}
	}
}

func TestChiselFingerprintFromStartupLog(t *testing.T) {
	log := "2026/12/01 10:00:00 server: Fingerprint UeT/SQ9Y8/WY0ejhCrGcHyxYbAMq1/TB3OIO7qXiYiQ=\n2026/12/01 10:00:00 server: Listening on http://0.0.0.0:11601\n"
	if got := chiselFingerprint(log); got != "UeT/SQ9Y8/WY0ejhCrGcHyxYbAMq1/TB3OIO7qXiYiQ=" {
		t.Fatalf("wrong server fingerprint: %q", got)
	}
}

func TestLigoloVersionGate(t *testing.T) {
	if ligoloAgentCompatible("Ligolo-ng 0.7.3 / build") {
		t.Fatal("0.7 agent lacks required 0.8 workflow")
	}
	if !ligoloAgentCompatible("Ligolo-ng 0.9.2 / build") {
		t.Fatal("0.9 agent should be accepted")
	}
	if !ligoloAgentCompatible("Ligolo-ng dev / build") {
		t.Fatal("development build should be accepted")
	}
}
