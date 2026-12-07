package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// Backend is derived from ONE value, e.g. "https://mybackend.example.com".
// Everything else (login URL, tunnel endpoint) is computed from it.
type Backend struct {
	BaseURL   string
	Host      string
	Hostname  string
	DialAddr  string
	UseTLS    bool
	Reachable bool
}

func ParseBackend(raw string) (*Backend, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	if u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("backend must look like https://host[:port], got %q", raw)
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return &Backend{
		BaseURL:  u.Scheme + "://" + u.Host,
		Host:     u.Host,
		Hostname: u.Hostname(),
		DialAddr: net.JoinHostPort(u.Hostname(), port),
		UseTLS:   u.Scheme == "https",
	}, nil
}

// LoginURL -> <host>/login?request_id=<id>
func (b *Backend) LoginURL(baseUrl, requestID string) string {
	return baseUrl + "/login?request_id=" + url.QueryEscape(requestID)
}

// Dial opens the raw connection used for the /stream upgrade.
// https -> TLS on :443, http -> plain TCP on :80 (or the explicit port).
func (b *Backend) Dial(ctx context.Context, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	if !b.UseTLS {
		return d.DialContext(ctx, "tcp", b.DialAddr)
	}
	td := &tls.Dialer{
		NetDialer: d,
		Config:    &tls.Config{ServerName: b.Hostname, MinVersion: tls.VersionTLS12},
	}
	return td.DialContext(ctx, "tcp", b.DialAddr)
}

// NewRequestID returns a random, unguessable ID for the browser-login flow.
func NewRequestID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		panic(err) // crypto/rand failing is unrecoverable
	}
	return hex.EncodeToString(buf)
}
