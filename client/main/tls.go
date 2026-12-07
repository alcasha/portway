package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"time"
)

// NewTLSConfig builds a *tls.Config. Build it once and reuse it (for the
// tunnel dialer and the login proxy's Transport); don't rebuild per connection.
func NewTLSConfig(o Config) (*tls.Config, error) {
	cfg := &tls.Config{
		ServerName:         o.Hostname,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: o.Insecure,
	}

	if o.CaPath != "" {
		pem, err := os.ReadFile(o.CaPath)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no valid PEM certificates in %s", o.CaPath)
		}
		cfg.RootCAs = pool
	}

	return cfg, nil
}

// DialTLSH2 is what Backend.Dial can call for https backends: it connects to
// dialAddr (ip:port) but verifies the certificate against cfg.ServerName, and
// offers ALPN "h2". It returns a *tls.Conn, which http.Transport needs in
// order to switch to HTTP/2.
func DialTLSH2(ctx context.Context, cfg *tls.Config, dialAddr string, timeout time.Duration) (net.Conn, error) {
	c := cfg.Clone()
	c.NextProtos = []string{"h2"}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second},
		Config:    c,
	}
	return d.DialContext(ctx, "tcp", dialAddr)
}
