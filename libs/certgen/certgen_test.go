package certgen

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestInitCAAndIssueCerts(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, "ca")
	srvDir := filepath.Join(dir, "server")
	agentDir := filepath.Join(dir, "agents", "office-1")

	caCrtPath, caKeyPath, err := InitCA(caDir, "Portway Test CA", 365)
	if err != nil {
		t.Fatalf("InitCA: %v", err)
	}

	caPEM, err := os.ReadFile(caCrtPath)
	if err != nil {
		t.Fatalf("read ca.crt: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse CA cert")
	}

	// Issue server cert with DNS and IP SANs.
	srvCrtPath, srvKeyPath, err := IssueCert(caCrtPath, caKeyPath, srvDir, "server", "tunnel.example.com", []string{"tunnel.example.com", "127.0.0.1"}, x509.ExtKeyUsageServerAuth, 365)
	if err != nil {
		t.Fatalf("IssueCert(server): %v", err)
	}
	if _, err := tls.LoadX509KeyPair(srvCrtPath, srvKeyPath); err != nil {
		t.Fatalf("LoadX509KeyPair(server): %v", err)
	}
	srvCert := parseCertFile(t, srvCrtPath)
	if _, err := srvCert.Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   "tunnel.example.com",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("verify server cert DNS: %v", err)
	}
	if _, err := srvCert.Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   "127.0.0.1",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("verify server cert IP: %v", err)
	}

	// Issue agent cert.
	agentCrtPath, agentKeyPath, err := IssueCert(caCrtPath, caKeyPath, agentDir, "agent", "office-1", []string{"office-1"}, x509.ExtKeyUsageClientAuth, 365)
	if err != nil {
		t.Fatalf("IssueCert(agent): %v", err)
	}
	if _, err := tls.LoadX509KeyPair(agentCrtPath, agentKeyPath); err != nil {
		t.Fatalf("LoadX509KeyPair(agent): %v", err)
	}
	agentCert := parseCertFile(t, agentCrtPath)
	if agentCert.Subject.CommonName != "office-1" {
		t.Fatalf("expected CommonName office-1, got %q", agentCert.Subject.CommonName)
	}
	if _, err := agentCert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("verify agent cert: %v", err)
	}
}

func parseCertFile(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("invalid PEM in %s", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert %s: %v", path, err)
	}
	return cert
}
