package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"github.com/alcasha/portway/libs/common"
	"github.com/alcasha/portway/libs/oidc"
	"github.com/alcasha/portway/libs/protocol"
	"github.com/alcasha/portway/server/session"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "cert" {
		os.Exit(runCertCommand(os.Args[2:]))
	}

	defaultPort := os.Getenv("SERVER_PORT")
	if defaultPort == "" {
		defaultPort = "8080"
	}
	defaultTLSStr := os.Getenv("SERVER_ENABLE_TLS")
	defaultCertPath := os.Getenv("CERT_PATH")
	defaultKeyPath := os.Getenv("KEY_FILE")
	defaultCertPass := os.Getenv("CERT_PASS")
	defaultClientCA := os.Getenv("TLS_CLIENT_CA")
	defaultAgentPort := os.Getenv("AGENT_PORT")
	defaultAgentCA := os.Getenv("AGENT_CLIENT_CA")

	// Parse the TLS string. Fallback to false if empty or invalid.
	defaultTLS, _ := strconv.ParseBool(defaultTLSStr)

	// 2. Define CLI Flags (Flags will override environment variables if provided)
	serverPort := flag.String("port", defaultPort,
		"The port for the proxy tunnel server to listen on.")

	enableTLS := flag.Bool("tls", defaultTLS,
		"Enable secure TLS (HTTPS) mode for the server connection. [Env: SERVER_ENABLE_TLS]")

	certPath := flag.String("cert", defaultCertPath,
		"Path to the SSL/TLS certificate file (e.g., server.crt). [Env: CERT_PATH]")

	keyFile := flag.String("key", defaultKeyPath,
		"Path to the SSL/TLS private key file (e.g., server.key). [Env: KEY_FILE]")

	certificatePassword := flag.String("key-pass", defaultCertPass,
		"Password or passphrase to decrypt the private key file, if encrypted. [Env: CERT_PASS]")

	clientCAPath := flag.String("client-ca", defaultClientCA,
		"Path to CA certificate bundle for optional mTLS client certificate authentication. [Env: TLS_CLIENT_CA]")

	agentPort := flag.String("agent-port", defaultAgentPort,
		"Port for persistent mTLS reverse-tunnel agents to connect on (disabled if empty). [Env: AGENT_PORT]")

	agentCAPath := flag.String("agent-ca", defaultAgentCA,
		"Path to CA certificate bundle for verifying reverse-tunnel agents (defaults to -client-ca). [Env: AGENT_CLIENT_CA]")
	flag.Parse()
	if *enableTLS {
		// 1. Ensure the paths are not blank strings
		if *certPath == "" || *keyFile == "" {
			log.Fatalf("Configuration Error: TLS is enabled, but both -cert and -key paths must be provided.")
		}

		// 2. Check if the Certificate File physically exists
		if _, err := os.Stat(*certPath); os.IsNotExist(err) {
			log.Fatalf("TLS Error: Certificate file not found at path: %s", *certPath)
		} else if err != nil {
			log.Fatalf("TLS Error: Cannot read certificate path: %v", err)
		}

		// 3. Check if the Key File physically exists
		if _, err := os.Stat(*keyFile); os.IsNotExist(err) {
			log.Fatalf("TLS Error: Private key file not found at path: %s", *keyFile)
		} else if err != nil {
			log.Fatalf("TLS Error: Cannot read key path: %v", err)
		}

	}

	mux := http.NewServeMux()

	cfg := oidc.LoadConfig()
	if *clientCAPath != "" {
		cfg.ClientCAPath = *clientCAPath
	}
	sessions := session.NewManager(cfg)
	session.StartSessionCleanup(sessions, time.Minute)

	auth, err := oidc.NewAuth(context.Background(), cfg)
	if err != nil {
		log.Fatalf("Failed to initialize auth provider (%s): %v", cfg.Provider, err)
	}
	if auth.GeneratedLocalToken != "" {
		log.Printf("[Auth] No LOCAL_AUTH_TOKENS configured; generated one-time startup token for local-admin: %s", auth.GeneratedLocalToken)
	}
	mux.HandleFunc("/session", func(w http.ResponseWriter, r *http.Request) {
		handleSession(sessions, auth, w, r)
	})

	// Server-driven login (the client never talks to the OIDC/OAuth provider).
	logins := newLoginStore()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		oc := auth.OAuthConfig(r.Header.Get("X-Redirect-Callback"))
		handleLogin(logins, auth, &oc, w, r)
	})
	agents := newAgentRegistry()

	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		handleCheckPort(sessions, agents, w, r)
	})
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		oc := auth.OAuthConfig(r.Header.Get("X-Redirect-Callback"))
		handleCallback(logins, auth, &oc, w, r)
	})
	mux.HandleFunc("/login/pool", func(w http.ResponseWriter, r *http.Request) {
		handleLoginPoll(logins, sessions, w, r)
	})
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		handleTunnelUpgrade(sessions, agents, w, r)
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "healthy"})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "404 page not found", http.StatusNotFound)
	})

	var serverCert *tls.Certificate
	if *enableTLS || *agentPort != "" {
		if *certPath == "" || *keyFile == "" {
			log.Fatalf("Configuration Error: TLS / agent listener requires both -cert and -key paths.")
		}
		loadedCert, err := loadServerTLSCert(*certPath, *keyFile, *certificatePassword)
		if err != nil {
			log.Fatalf("TLS Error: %v", err)
		}
		serverCert = &loadedCert
	}

	if *agentPort != "" {
		caFile := *agentCAPath
		if caFile == "" {
			caFile = *clientCAPath
		}
		if caFile == "" {
			log.Fatalf("Configuration Error: -agent-port requires -agent-ca (or -client-ca) to verify connecting agents.")
		}
		if err := startAgentListener(*agentPort, *serverCert, caFile, agents); err != nil {
			log.Fatalf("Agent Listener Error: %v", err)
		}
	}

	if *enableTLS {
		fmt.Printf("[Server] Proxy tunnel server listening on :%s (HTTPS)\n", *serverPort)

		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{*serverCert},
		}
		if *clientCAPath != "" {
			caPEM, err := os.ReadFile(*clientCAPath)
			if err != nil {
				log.Fatalf("TLS Error: Cannot read client CA file %s: %v", *clientCAPath, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				log.Fatalf("TLS Error: No valid certificates found in client CA file %s", *clientCAPath)
			}
			tlsCfg.ClientCAs = pool
			tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
		server := &http.Server{
			Addr:      ":" + *serverPort,
			Handler:   mux,
			TLSConfig: tlsCfg,
		}
		if err := server.ListenAndServeTLS("", ""); err != nil {
			fmt.Printf("Server failed: %v\n", err)
		}
	} else {
		fmt.Printf("[Server] Proxy tunnel server listening on :%s (HTTP)\n", *serverPort)
		if err := http.ListenAndServe(":"+*serverPort, mux); err != nil {
			fmt.Printf("Server failed: %v\n", err)
		}
	}
}
func loadServerTLSCert(certPath, keyFile, password string) (tls.Certificate, error) {
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read certificate file: %w", err)
	}
	keyBytes, err := os.ReadFile(keyFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read key file: %w", err)
	}
	if password == "" {
		cert, err := tls.X509KeyPair(certBytes, keyBytes)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("parse X509 key pair: %w", err)
		}
		return cert, nil
	}
	block, _ := pem.Decode(keyBytes)
	if block == nil {
		return tls.Certificate{}, fmt.Errorf("failed to parse private key PEM data")
	}
	privateKey, err := ssh.ParseRawPrivateKeyWithPassphrase(block.Bytes, []byte(password))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("decrypt PKCS#8 private key: %w", err)
	}
	certBlock, _ := pem.Decode(certBytes)
	if certBlock == nil {
		return tls.Certificate{}, fmt.Errorf("failed to parse certificate PEM data")
	}
	return tls.Certificate{
		Certificate: [][]byte{certBlock.Bytes},
		PrivateKey:  privateKey,
	}, nil
}

func getClientIP(r *http.Request) string {
	forwarded := r.Header.Get("X-Forwarded-For")

	if forwarded != "" {
		ips := strings.Split(forwarded, ",")
		ip := strings.TrimSpace(ips[0])

		if parsed := net.ParseIP(ip); parsed != nil {
			return parsed.String()
		}
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}

	return r.RemoteAddr
}

func handleSession(
	sessions *session.Manager,
	auth *oidc.Auth,
	w http.ResponseWriter,
	r *http.Request,
) {
	switch r.Method {
	case http.MethodPost:
		// fall through to creation below
	case http.MethodDelete:
		handleSessionDelete(sessions, w, r)
		return
	default:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Authenticate via mTLS client certificate (if local auth is enabled and a valid cert was presented)
	// or via Bearer token (local token, OIDC token, or GitHub token).
	var email string
	if auth.HasLocal() && r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
		leaf := r.TLS.VerifiedChains[0][0]
		if len(leaf.EmailAddresses) > 0 && strings.TrimSpace(leaf.EmailAddresses[0]) != "" {
			email = strings.TrimSpace(leaf.EmailAddresses[0])
		} else if strings.TrimSpace(leaf.Subject.CommonName) != "" {
			email = strings.TrimSpace(leaf.Subject.CommonName)
		} else {
			email = "mtls-client"
		}
	} else {
		header := r.Header.Get("Authorization")
		parts := strings.Fields(header)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			http.Error(w, "Missing Bearer token", http.StatusUnauthorized)
			return
		}
		var err error
		email, err = auth.Verify(r.Context(), parts[1])
		if err != nil {
			http.Error(w, "Invalid access token", http.StatusUnauthorized)
			return
		}
	}

	headerVal := r.Header.Get("X-Encrypted")
	if headerVal == "" {
		fmt.Println("Error: X-Encrypted header is missing")
		return
	}

	// 2. Parse the string ("1") back into a standard integer (1)
	num, err := strconv.Atoi(headerVal)
	if err != nil {
		fmt.Println("Error: Header value is not a valid number")
		return
	}
	if num < 0 || num > 2 {
		fmt.Println("Error: Invalid encryption algorithm ID")
		return
	}
	algo := protocol.EncryptionAlgorithm(num)
	// Create the application session only after authentication.
	s, err := sessions.Create(email, getClientIP(r), algo)
	if err != nil {
		http.Error(w, "Failed to create session", http.StatusInternalServerError)
		return
	}

	// Return the session credentials.
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	response := sessionResponse{
		SessionID:     s.ID,
		Key:           base64.StdEncoding.EncodeToString(s.Key[:]),
		ExpiresAt:     s.AbsoluteExpiresAt,
		IdleExpiresAt: s.IdleExpiresAt,
	}

	w.WriteHeader(http.StatusCreated)
	if err := json.NewEncoder(w).Encode(response); err != nil {
		// The response may already have been partially written.
		return
	}
}
func handleCheckPort(sessions *session.Manager,
	agents *agentRegistry,
	w http.ResponseWriter,
	r *http.Request) {
	sessionID := r.Header.Get(common.SESSION_ID_KEY)
	sess, err := sessions.Get(sessionID)
	if sessionID == "" || err != nil {
		http.Error(w, "Unauthorized: invalid or expired session", http.StatusUnauthorized)
		return
	}
	_ = sessions.Touch(sessionID)

	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // cap at 1 MiB
	if err != nil {
		http.Error(w, "Internal server Error, Invalid Payload", http.StatusBadRequest)
		return
	}

	// --- Parse framing ---
	if len(raw) < 2 {
		http.Error(w, "Invalid packet: too short", http.StatusBadRequest)
		return
	}

	alg := protocol.EncryptionAlgorithm(raw[0])
	n := int(raw[1])

	if len(raw) < 2+n {
		http.Error(w, "Invalid packet: truncated payload", http.StatusBadRequest)
		return
	}
	payload := raw[2 : 2+n]

	// --- Decrypt or use as-is ---
	if alg != protocol.EncryptionNone {
		payload, err = protocol.Decrypt(alg, sess.Key[:], payload)
		if err != nil {
			http.Error(w, "Internal server Error, decrypt failed", http.StatusBadRequest)
			return
		}
	}
	var in struct {
		Target   string `json:"target"`
		TargetID string `json:"target_id"`
	}
	if err := json.Unmarshal(payload, &in); err != nil {
		http.Error(w, "Bad Request: invalid JSON", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodDelete {
		sess.DeleteConnection(in.TargetID)
		w.WriteHeader(http.StatusAccepted)
	} else {
		reachable := false
		if agentID, agentTarget, isAgent := ParseAgentTarget(in.Target); isAgent {
			reachable = agents.Check(r.Context(), agentID, agentTarget)
		} else {
			reachable = common.CheckPort(in.Target, 1*time.Minute)
		}
		if reachable {
			if in.TargetID != "" {
				sess.UpdateConnection(in.TargetID, in.Target)
				w.WriteHeader(http.StatusOK)
			} else {
				id := uuid.New()
				// 2. Convert it to its standard string representation
				idString := id.String()
				in.TargetID = idString
				sess.SetConnection(idString, in.Target)
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")

				// 2. Explicitly set the 200 OK status code
				w.WriteHeader(http.StatusCreated)

				// 3. Write the string body
				io.WriteString(w, idString)
			}
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(w, "Destination host or port is unreachable")
		}
	}

}
func handleTunnelUpgrade(
	sessions *session.Manager,
	agents *agentRegistry,
	w http.ResponseWriter,
	r *http.Request,
) {
	sessionID := r.Header.Get(common.WEBSOCKET_SESSION_ID_KEY)
	sess, err := sessions.Get(sessionID)
	if sessionID == "" || err != nil {
		http.Error(w, "Unauthorized: invalid or expired session", http.StatusUnauthorized)
		return
	}
	_ = sessions.Touch(sessionID)

	streamID := r.Header.Get(common.STREAM_ID_KEY)
	if streamID == "" {
		http.Error(w, "Bad Request: Missing Stream ID", http.StatusBadRequest)
		return
	}
	targetAddr, ok := sess.GetConnection(streamID)
	if !ok {
		http.Error(w, "Bad Request: Unknown Stream ID", http.StatusBadRequest)
		return
	}
	agentID, agentTarget, isAgent := ParseAgentTarget(targetAddr)
	if !isAgent && !common.CheckPort(targetAddr, 30*time.Second) {
		errMsg := fmt.Sprintf("The target address %s is unreachable or closed", targetAddr)
		log.Println(errMsg)
		http.Error(w, errMsg, http.StatusServiceUnavailable)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Webserver doesn't support hijacking", http.StatusInternalServerError)
		return
	}

	clientConn, bufrw, err := hj.Hijack()
	if err != nil {
		log.Printf("Error while hijacking, %s", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()
	log.Printf("Absolute Expired at %s, Idle Timeout at %s",
		sess.AbsoluteExpiresAt.Format("2006-01-02 15:04:05"),
		sess.IdleExpiresAt.Format("2006-01-02 15:04:05"),
	)
	backendConnectTimeout := time.Until(sess.AbsoluteExpiresAt)
	tunnelIdleTimeout := time.Until(sess.IdleExpiresAt)
	var backendConn net.Conn
	if isAgent {
		dialCtx, cancel := context.WithTimeout(r.Context(), backendConnectTimeout)
		backendConn, err = agents.Dial(dialCtx, agentID, agentTarget)
		cancel()
	} else {
		backendConn, err = net.DialTimeout("tcp", targetAddr, backendConnectTimeout)
	}
	if err != nil {
		bufrw.WriteString("HTTP/1.1 502 Bad Gateway\r\n\r\n")
		bufrw.Flush()
		return
	}
	defer backendConn.Close()

	// Using sequential WriteStrings to avoid inefficient string concatenation warning!
	bufrw.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	bufrw.WriteString("Upgrade: ")
	bufrw.WriteString("websocket")
	bufrw.WriteString("\r\n")
	bufrw.WriteString("Connection: Upgrade\r\n\r\n")
	bufrw.Flush()
	log.Printf("[Server] Tunnel active: %s <-> %s", sess.UserID, targetAddr)

	wrappedClient := &idleTimeoutConn{
		Conn:        clientConn,
		r:           bufrw.Reader,
		idleTimeout: tunnelIdleTimeout,
	}

	wrappedTarget := &idleTimeoutConn{
		Conn:        backendConn,
		r:           backendConn,
		idleTimeout: tunnelIdleTimeout,
	}
	clientWriter := protocol.NewFrameWriter(clientConn)

	errChan := make(chan error, 2)
	go func() {
		for {
			frame, err := protocol.ReadFrame(wrappedClient, sess.Key[:])
			if err != nil {
				errChan <- err
				return
			}
			if frame.StreamID != 1 {
				errChan <- fmt.Errorf("unexpected stream ID: %d", frame.StreamID)
				return
			}

			log.Printf("[Server] Incomming tunnel: %s <-> %s (%s)", sess.UserID, targetAddr, string(frame.Type))
			switch frame.Type {
			case protocol.TypeData:
				if err := protocol.WriteFull(backendConn, frame.Payload); err != nil {
					errChan <- err
					return
				}

			case protocol.TypeFIN:
				// The client has finished sending data.
				if cw, ok := backendConn.(interface{ CloseWrite() error }); ok {
					if err := cw.CloseWrite(); err != nil {
						errChan <- err
						return
					}
				} else {
					errChan <- io.EOF
					return
				}

			case protocol.TypePing:
				if err := clientWriter.WriteFrame(protocol.Frame{
					Type:       protocol.TypePong,
					Encryption: sess.Encrypted,
					StreamID:   frame.StreamID,
					Payload:    frame.Payload,
				}, sess.Key[:]); err != nil {
					errChan <- err
					return
				}

			case protocol.TypePong:
				// Keepalive response; no forwarding required.

			case protocol.TypeClose:
				errChan <- io.EOF
				return

			default:
				errChan <- fmt.Errorf("unexpected client frame type: 0x%02x", frame.Type)
				return
			}
		}
	}()

	// Backend -> server -> client.
	// Raw backend TCP data is wrapped in TypeData frames.
	go func() {
		buf := make([]byte, 32*1024)

		for {
			n, err := wrappedTarget.Read(buf)

			if n > 0 {
				payload := append([]byte(nil), buf[:n]...)

				if writeErr := clientWriter.WriteFrame(protocol.Frame{
					Type:       protocol.TypeData,
					Encryption: sess.Encrypted,
					StreamID:   1,
					Payload:    payload,
				}, sess.Key[:]); writeErr != nil {
					errChan <- writeErr
					return
				}

				log.Printf("[Server] Replying: %s <-> %s (%s)", sess.UserID, targetAddr, string(protocol.TypeData))
			}

			if err != nil {
				errChan <- err
				return
			}
		}
	}()

	pipeErr := <-errChan

	// Notify the client using a framed control message, not raw text.
	var netErr net.Error
	if errors.As(pipeErr, &netErr) && netErr.Timeout() {
		log.Printf(
			"[Server] Tunnel to %s timed out after inactivity (%v).",
			targetAddr,
			tunnelIdleTimeout,
		)

		_ = clientWriter.WriteFrame(protocol.Frame{
			Type:       protocol.TypeIdleTimeout,
			Encryption: protocol.EncryptionNone,
			StreamID:   1,
			Payload:    []byte("idle timeout"),
		}, sess.Key[:])
	} else if pipeErr != nil && !errors.Is(pipeErr, io.EOF) {
		log.Printf("[Server] Tunnel to %s disconnected: %v", targetAddr, pipeErr)
	} else {
		log.Printf("[Server] Tunnel to %s closed cleanly.", targetAddr)
	}

	// Closing both sockets releases the other forwarding goroutine.
	_ = clientConn.Close()
	_ = backendConn.Close()
}

type idleTimeoutConn struct {
	net.Conn
	r           io.Reader // Captures the buffered reader context safely
	idleTimeout time.Duration
}

func (c *idleTimeoutConn) Read(b []byte) (n int, err error) {
	// Pushes the timeout window forward before evaluating data streams
	_ = c.SetReadDeadline(time.Now().Add(c.idleTimeout))

	return c.r.Read(b)
}

// sessionResponse is what clients receive from POST /session.
type sessionResponse struct {
	SessionID     string    `json:"session_id"`
	Key           string    `json:"key"` // base64 (std), 32 bytes
	ExpiresAt     time.Time `json:"expires_at"`
	IdleExpiresAt time.Time `json:"idle_expires_at"`
}

// handleSessionDelete revokes a session (client sign-out).
func handleSessionDelete(sessions *session.Manager, w http.ResponseWriter, r *http.Request) {
	id := r.Header.Get("X-Session-ID")
	if id == "" {
		http.Error(w, "Missing session ID", http.StatusUnauthorized)
		return
	}
	sessions.Delete(id) // idempotent
	w.WriteHeader(http.StatusNoContent)
}
