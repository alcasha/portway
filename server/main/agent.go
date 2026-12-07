package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/alcasha/portway/libs/agentmux"
)

const agentTargetPrefix = "agent://"

// ParseAgentTarget parses targets of the form "agent://<agent-id>/<host:port>".
func ParseAgentTarget(raw string) (agentID, target string, ok bool) {
	if !strings.HasPrefix(raw, agentTargetPrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(raw, agentTargetPrefix)
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 || slash+1 >= len(rest) {
		return "", "", false
	}
	return rest[:slash], rest[slash+1:], true
}

type agentRegistry struct {
	mu     sync.RWMutex
	agents map[string]*agentmux.Session
}

func newAgentRegistry() *agentRegistry {
	return &agentRegistry{agents: make(map[string]*agentmux.Session)}
}

func (r *agentRegistry) Register(agentID string, sess *agentmux.Session) {
	r.mu.Lock()
	prev := r.agents[agentID]
	r.agents[agentID] = sess
	r.mu.Unlock()
	if prev != nil && prev != sess {
		_ = prev.Close()
	}
}

func (r *agentRegistry) Unregister(agentID string, sess *agentmux.Session) {
	r.mu.Lock()
	if r.agents[agentID] == sess {
		delete(r.agents, agentID)
	}
	r.mu.Unlock()
}

func (r *agentRegistry) Get(agentID string) (*agentmux.Session, bool) {
	r.mu.RLock()
	sess, ok := r.agents[agentID]
	r.mu.RUnlock()
	return sess, ok
}

func (r *agentRegistry) Dial(ctx context.Context, agentID, target string) (net.Conn, error) {
	sess, ok := r.Get(agentID)
	if !ok {
		return nil, fmt.Errorf("agent %q is not connected", agentID)
	}
	return sess.OpenStream(ctx, target)
}

func (r *agentRegistry) Check(ctx context.Context, agentID, target string) bool {
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := r.Dial(checkCtx, agentID, target)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func startAgentListener(port string, cert tls.Certificate, clientCAPath string, registry *agentRegistry) error {
	caPEM, err := os.ReadFile(clientCAPath)
	if err != nil {
		return fmt.Errorf("read agent client CA %s: %w", clientCAPath, err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("no valid certificates in agent client CA %s", clientCAPath)
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}

	ln, err := tls.Listen("tcp", ":"+port, tlsCfg)
	if err != nil {
		return fmt.Errorf("listen mTLS agent port :%s: %w", port, err)
	}
	log.Printf("[Agent] Listening for reverse-tunnel agents on :%s (mTLS)", port)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				log.Printf("[Agent] Accept error: %v", err)
				return
			}
			go handleAgentConn(conn, registry)
		}
	}()
	return nil
}

func handleAgentConn(rawConn net.Conn, registry *agentRegistry) {
	tlsConn, ok := rawConn.(*tls.Conn)
	if !ok {
		_ = rawConn.Close()
		return
	}
	if err := tlsConn.Handshake(); err != nil {
		log.Printf("[Agent] mTLS handshake failed from %s: %v", rawConn.RemoteAddr(), err)
		_ = rawConn.Close()
		return
	}
	state := tlsConn.ConnectionState()
	if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		log.Printf("[Agent] Rejected unverified agent from %s", rawConn.RemoteAddr())
		_ = rawConn.Close()
		return
	}
	leaf := state.VerifiedChains[0][0]
	agentID := strings.TrimSpace(leaf.Subject.CommonName)
	if agentID == "" && len(leaf.DNSNames) > 0 {
		agentID = strings.TrimSpace(leaf.DNSNames[0])
	}
	if agentID == "" {
		agentID = rawConn.RemoteAddr().String()
	}

	sess := agentmux.NewSession(tlsConn, true)
	registry.Register(agentID, sess)
	log.Printf("[Agent] Connected: %s (%s)", agentID, rawConn.RemoteAddr())

	sess.StartReader()

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	defer func() {
		registry.Unregister(agentID, sess)
		_ = sess.Close()
		log.Printf("[Agent] Disconnected: %s", agentID)
	}()

	for {
		select {
		case <-sess.Done():
			return
		case <-ticker.C:
			if err := sess.Ping(); err != nil {
				return
			}
		}
	}
}
