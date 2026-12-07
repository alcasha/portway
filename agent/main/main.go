package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/alcasha/portway/libs/agentmux"
)

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func durationOrDefault(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

func parseAllowList(raw string) map[string]struct{} {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	out := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(part); t != "" {
			out[t] = struct{}{}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func loadAgentTLSConfig(certPath, keyPath, caPath, serverName string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load agent cert/key: %w", err)
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read CA file %s: %w", caPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no valid certificates in CA file %s", caPath)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   serverName,
		MinVersion:   tls.VersionTLS12,
	}, nil
}

func main() {
	serverAddr := flag.String("server", envOrDefault("AGENT_SERVER", ""), "Server mTLS address (host:port). [Env: AGENT_SERVER]")
	certPath := flag.String("cert", envOrDefault("AGENT_CERT", ""), "Path to agent client certificate PEM. [Env: AGENT_CERT]")
	keyPath := flag.String("key", envOrDefault("AGENT_KEY", ""), "Path to agent client private key PEM. [Env: AGENT_KEY]")
	caPath := flag.String("ca", envOrDefault("AGENT_CA", ""), "Path to server CA certificate PEM. [Env: AGENT_CA]")
	serverName := flag.String("server-name", envOrDefault("AGENT_SERVER_NAME", ""), "Optional TLS server name (SNI) override. [Env: AGENT_SERVER_NAME]")
	allowRaw := flag.String("allow", envOrDefault("AGENT_ALLOW_TARGETS", ""), "Optional comma-separated allowlist of host:port targets. [Env: AGENT_ALLOW_TARGETS]")
	dialTimeout := flag.Duration("dial-timeout", durationOrDefault("AGENT_DIAL_TIMEOUT", 15*time.Second), "Timeout for dialing internal targets. [Env: AGENT_DIAL_TIMEOUT]")
	reconnectWait := flag.Duration("reconnect", durationOrDefault("AGENT_RECONNECT_INTERVAL", 5*time.Second), "Base reconnect delay after disconnect. [Env: AGENT_RECONNECT_INTERVAL]")
	flag.Parse()

	if *serverAddr == "" || *certPath == "" || *keyPath == "" || *caPath == "" {
		log.Fatalf("Configuration Error: -server, -cert, -key, and -ca are all required.")
	}

	tlsCfg, err := loadAgentTLSConfig(*certPath, *keyPath, *caPath, *serverName)
	if err != nil {
		log.Fatalf("TLS Error: %v", err)
	}
	allowList := parseAllowList(*allowRaw)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	backoff := *reconnectWait
	maxBackoff := 60 * time.Second

	for {
		if ctx.Err() != nil {
			log.Println("[Agent] Shutting down.")
			return
		}

		err := runOnce(ctx, *serverAddr, tlsCfg, allowList, *dialTimeout)
		if ctx.Err() != nil {
			log.Println("[Agent] Shutting down.")
			return
		}
		if err != nil {
			log.Printf("[Agent] Connection ended (%v); reconnecting in %s...", err, backoff)
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

func runOnce(ctx context.Context, serverAddr string, tlsCfg *tls.Config, allowList map[string]struct{}, dialTimeout time.Duration) error {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: dialTimeout},
		Config:    tlsCfg,
	}
	conn, err := dialer.DialContext(ctx, "tcp", serverAddr)
	if err != nil {
		return err
	}
	log.Printf("[Agent] Connected to %s via mTLS", serverAddr)

	sess := agentmux.NewSession(conn, false)
	go func() {
		<-ctx.Done()
		_ = sess.Close()
	}()

	return sess.Serve(func(stream net.Conn, target string) {
		handleStream(sess, stream, target, allowList, dialTimeout)
	})
}

func handleStream(sess *agentmux.Session, stream net.Conn, target string, allowList map[string]struct{}, dialTimeout time.Duration) {
	st := stream.(*agentmux.Stream)
	if len(allowList) > 0 {
		if _, ok := allowList[target]; !ok {
			log.Printf("[Agent] Denied target %q (not in allowlist)", target)
			_ = sess.AcceptOpenErr(st.ID(), fmt.Errorf("target %q not allowed by agent", target))
			return
		}
	}

	backend, err := net.DialTimeout("tcp", target, dialTimeout)
	if err != nil {
		log.Printf("[Agent] Dial %s failed: %v", target, err)
		_ = sess.AcceptOpenErr(st.ID(), err)
		return
	}
	if err := sess.AcceptOpenOK(st.ID()); err != nil {
		_ = backend.Close()
		_ = stream.Close()
		return
	}

	log.Printf("[Agent] Forwarding stream %d -> %s", st.ID(), target)
	pipeBidirectional(stream, backend)
	log.Printf("[Agent] Closed stream %d -> %s", st.ID(), target)
}

func pipeBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
			// Best-effort copy; close triggers the peer goroutine to exit.
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}

	go copyOne(a, b)
	go copyOne(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
