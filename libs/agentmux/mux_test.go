package agentmux

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

func generateTestPKI(t *testing.T) (caPool *x509.CertPool, serverCert, agentCert tls.Certificate) {
	t.Helper()

	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)

	signLeaf := func(serial int64, cn string, extUsage x509.ExtKeyUsage, ips []net.IP) tls.Certificate {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("leaf key: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{extUsage},
			IPAddresses:  ips,
			DNSNames:     []string{cn},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("leaf cert: %v", err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("x509 key pair: %v", err)
		}
		return pair
	}

	serverCert = signLeaf(2, "localhost", x509.ExtKeyUsageServerAuth, []net.IP{net.ParseIP("127.0.0.1")})
	agentCert = signLeaf(3, "office-agent-1", x509.ExtKeyUsageClientAuth, nil)
	return caPool, serverCert, agentCert
}

func TestMTLSAgentMux_StreamsPingAndErrors(t *testing.T) {
	caPool, serverCert, agentCert := generateTestPKI(t)

	// Start an internal TCP echo server that only the agent will dial.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Start mTLS server listener.
	srvLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer srvLn.Close()

	srvSessCh := make(chan *Session, 1)
	go func() {
		conn, err := srvLn.Accept()
		if err != nil {
			return
		}
		tlsConn := conn.(*tls.Conn)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		sess := NewSession(tlsConn, true)
		sess.StartReader()
		srvSessCh <- sess
	}()

	// Agent dials outbound over mTLS.
	agentConn, err := tls.Dial("tcp", srvLn.Addr().String(), &tls.Config{
		Certificates: []tls.Certificate{agentCert},
		RootCAs:      caPool,
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("agent tls dial: %v", err)
	}
	agentSess := NewSession(agentConn, false)
	defer agentSess.Close()

	go func() {
		_ = agentSess.Serve(func(stream net.Conn, target string) {
			st := stream.(*Stream)
			if target == "blocked:9999" {
				_ = agentSess.AcceptOpenErr(st.ID(), errors.New("blocked target"))
				return
			}
			backend, err := net.DialTimeout("tcp", target, 2*time.Second)
			if err != nil {
				_ = agentSess.AcceptOpenErr(st.ID(), err)
				return
			}
			_ = agentSess.AcceptOpenOK(st.ID())
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); _, _ = io.Copy(backend, stream); _ = backend.Close() }()
			go func() { defer wg.Done(); _, _ = io.Copy(stream, backend); _ = stream.Close() }()
			wg.Wait()
		})
	}()

	srvSess := <-srvSessCh
	defer srvSess.Close()

	// 1. Ping/Pong keepalive.
	if err := srvSess.Ping(); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}

	// 2. Rejected target returns OpenErr.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := srvSess.OpenStream(ctx, "blocked:9999"); err == nil {
		t.Fatal("expected OpenStream to fail for blocked target")
	}

	// 3. Multiple concurrent echo streams through the persistent mTLS tunnel.
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, err := srvSess.OpenStream(ctx, echoLn.Addr().String())
			if err != nil {
				t.Errorf("OpenStream %d: %v", idx, err)
				return
			}
			defer st.Close()

			msg := []byte(fmt.Sprintf("hello-from-stream-%d", idx))
			if _, err := st.Write(msg); err != nil {
				t.Errorf("Write %d: %v", idx, err)
				return
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(st, buf); err != nil {
				t.Errorf("ReadFull %d: %v", idx, err)
				return
			}
			if !bytes.Equal(buf, msg) {
				t.Errorf("stream %d mismatch: got %q, want %q", idx, buf, msg)
			}
		}(i)
	}
	wg.Wait()
}
