package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"time"
)

// ProxyServer wraps http.Server to allow programmatic stopping.
type ProxyServer struct {
	server *http.Server
	m      *Manager
}

func StartProxyServer(m *Manager) (*ProxyServer, error) {
	scheme := "http"
	if m.Cfg.SSL {
		scheme = "https"
	}

	target, err := url.Parse(fmt.Sprintf("%s://%s", scheme, m.Cfg.Hostname))
	if err != nil {
		return nil, fmt.Errorf("invalid target URL: %w", err)
	}

	// Custom Transport using net.Dial/DialContext to control physical routing
	customTransport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialer := &net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 30 * time.Second,
			}
			// Physically route traffic to the targetHost (ip:port)
			return dialer.DialContext(ctx, network, m.Cfg.Host)
		},
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // Handy if your local/test backend uses self-signed SSL
		},
	}

	// Setup ReverseProxy
	listenAddr := ":" + strconv.Itoa(m.ClientPort)
	proxy := &httputil.ReverseProxy{
		Transport: customTransport,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = m.Cfg.Hostname
			r.Out.Header.Add("X-Redirect-Callback", "http://"+m.ClientHost+listenAddr+"/callback")
		},
	}

	server := &http.Server{
		Addr:    listenAddr,
		Handler: proxy,
	}

	// Start the proxy in a background goroutine so it doesn't block execution
	go func() {
		m.logf(LogInfo, "[Proxy] Listening on %s", listenAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			m.logf(LogError, "[Proxy] Server error: %v", err)
		}
	}()

	return &ProxyServer{server: server, m: m}, nil
}

// Stop gracefully shuts down the proxy server programmatically.
func (p *ProxyServer) StopProxyServer(m *Manager) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := p.server.Shutdown(ctx)
	if err != nil {
		m.logf(LogError, "[Proxy] Error during proxy shutdown: %v", err)
	} else {
		m.logf(LogInfo, "[Proxy] Stopped successfully.")
	}
	return err
}
