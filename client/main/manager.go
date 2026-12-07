package main

// Manager is the UI-agnostic core shared by the Fyne and tview front-ends.
//
// Threading rule: every Manager method and field is touched on the UI thread only.
// Background goroutines (poller, tunnel runners) hop back with m.Dispatch:
//   - Fyne:  func(f func()) { fyne.Do(f) }
//   - tview: func(f func()) { app.QueueUpdateDraw(f) }
//
// It relies on these from your existing shared code:
//   type Tunnel struct { LocalPort, Protocol, Target, Status, ActiveConns string }
//   func isPortFree(port int, tunnels []Tunnel) bool
//   func findFreePort(start int) int

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/alcasha/portway/libs/common"
	"github.com/alcasha/portway/libs/protocol"
)

type LogLevel int

const (
	LogInfo LogLevel = iota
	LogOK
	LogError
)

const (
	statusActive  = "● Active"
	statusStopped = "○ Stopped"
	statusError   = "✖ Error"
)

type Manager struct {
	// ---- state the UI renders (read-only for the UI) ----
	Cfg     Config
	Backend *Backend
	Tunnels []Tunnel

	LoggedIn    bool
	LoggingIn   bool
	LoginURL    string // verification link from Keycloak
	LoginCode   string // user code to confirm in the browser
	LoginStatus string

	// ---- hooks set by the UI ----
	Dispatch func(func())
	OnLog    func(level LogLevel, msg string)
	OnChange func()
	OpenURL  func(url string) // open the sign-in link in a browser

	session        *SessionInfo
	sessionBackend *Backend // backend the session belongs to (for revoke)
	requestID      string
	loginCancel    context.CancelFunc
	runners        map[string]*TunnelRunner // keyed by local port
	Proxy          *ProxyServer

	ClientHost string
	ClientPort int
	ProxyURL   string
	UIMode     string
}

func NewManager(cfg Config, dispatch func(func())) *Manager {
	m := &Manager{Cfg: cfg, Dispatch: dispatch, runners: map[string]*TunnelRunner{}}
	b, err := cfg.Backend()
	if err != nil { // saved settings unusable -> fall back
		m.Cfg = DefaultConfig()
		b, _ = m.Cfg.Backend()
	}

	m.Backend = b
	if !common.CheckPort(b.Host, 30*time.Second) {
		m.logf(LogError, "Server unreachable")
	}
	return m
}

func (m *Manager) logf(l LogLevel, format string, args ...any) {
	if m.OnLog != nil {
		m.OnLog(l, fmt.Sprintf(format, args...))
	}
}
func (m *Manager) IsBackendHealthy() error {
	if m.Cfg.SSL {

	} else {
		if !common.CheckPort(m.Backend.Host, 30*time.Second) {
			return errors.New("Backend unreachable")
		}
	}
	proxy, err := StartProxyServer(m)
	if err != nil {
		return err
	}
	url := m.ProxyURL + "/health"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {

		proxy.StopProxyServer(m)
		return fmt.Errorf("build request: %w", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {

		proxy.StopProxyServer(m)
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	proxy.StopProxyServer(m)
	// Drain body so the connection can be reused
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("backend %q is reachable, but hostname %q got HTTP %d; it may be handled by a different HTTP server",
			m.Cfg.Host, m.Cfg.Hostname, resp.StatusCode)
	}
	return nil
}
func (m *Manager) Init() {
	err := m.IsBackendHealthy()
	if err != nil {
		m.logf(LogError, "Backend unreachable, %s", err)
		m.Backend.Reachable = false
	} else {
		m.Backend.Reachable = true
	}
}
func (m *Manager) changed() {
	if m.OnChange != nil {
		m.OnChange()
	}
}
func (m *Manager) StartLogin() error {
	proxy, err := StartProxyServer(m)
	m.Proxy = proxy
	if err != nil {
		log.Fatalf("Failed to start proxy: %v", err)
		return err
	}
	if m.LoggedIn {
		return errors.New("already signed in")
	}
	if m.LoggingIn {
		return nil
	}
	id := NewRequestID()
	secret := NewRequestID()

	// proxyLogin :=
	b := m.Backend
	m.requestID = id
	m.LoginURL = b.LoginURL(m.ProxyURL, id)
	m.LoginCode = userCode(id)
	m.LoginStatus = "Waiting for approval…"
	m.LoggingIn = true

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	m.loginCancel = cancel

	stale := func() bool { return !m.LoggingIn || m.requestID != id }

	go func() {
		sess, err := PollLogin(ctx, b, m.ProxyURL, id, secret, 3*time.Second, func(attempt int, lastErr error) {
			m.Dispatch(func() {
				if stale() {
					return
				}
				msg := fmt.Sprintf("Waiting for approval… (attempt %d)", attempt)
				if lastErr != nil {
					msg += " · " + lastErr.Error()
				}
				m.LoginStatus = msg
				m.changed()
			})
		}, m.Cfg.Encryption)
		m.Dispatch(func() {
			if stale() { // cancelled or superseded
				return
			}
			m.loginCancel()
			m.LoggingIn = false
			if err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					err = errors.New("timed out waiting for approval")
				}
				m.logf(LogError, "Sign-in failed: %v", err)
				m.changed()
				return
			}
			m.completeLogin(sess, b)
		})
	}()

	m.logf(LogInfo, "Sign-in started — confirm code %s in your browser", m.LoginCode)
	m.changed()
	if m.OpenURL != nil {
		m.OpenURL(m.LoginURL)
	}
	return nil
}

func (m *Manager) completeLogin(sess *SessionInfo, b *Backend) {
	m.session, m.sessionBackend = sess, b
	m.LoggedIn = true
	m.logf(LogOK, "Signed in")
	m.startAll() // resume tunnels that existed before a sign-out
	m.changed()
}

func (m *Manager) CancelLogin() {
	if !m.LoggingIn {
		return
	}
	m.loginCancel()
	m.LoggingIn = false
	m.logf(LogInfo, "Sign-in cancelled")
	m.changed()
}

func (m *Manager) Logout() {
	m.CancelLogin()
	if !m.LoggedIn {
		return
	}
	m.stopAll()
	if m.session != nil {
		id := m.session.ID
		m.session.Key = [32]byte{}
		m.session, m.sessionBackend = nil, nil
		go func() { // best-effort server-side revoke
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = DeleteSession(ctx, m.ProxyURL, id)
		}()
	}
	m.LoggedIn = false
	for i := range m.Tunnels {
		m.Tunnels[i].Status = statusStopped
		m.Tunnels[i].ActiveConns = "0"
	}
	clear(m.Tunnels)
	m.Tunnels = m.Tunnels[:0]
	m.logf(LogInfo, "Signed out — tunnels stopped")
	m.changed()
	m.Proxy.StopProxyServer(m)
}

// ---------------------------------------------------------------- settings

func (m *Manager) ApplyConfig(c Config) error {
	nb, err := c.Backend()
	if err != nil {
		return err
	}
	backendChanged := c.Host != m.Cfg.Host || c.SSL != m.Cfg.SSL
	m.Cfg, m.Backend = c, nb
	m.logf(LogOK, "Settings saved: host=%s ssl=%v encrypted=%v", c.Host, c.SSL, c.Encrypted)

	switch {
	case backendChanged && (m.LoggedIn || m.LoggingIn):
		m.logf(LogInfo, "Backend changed — please sign in again")
		m.Logout() // also cancels a pending sign-in
	case m.LoggedIn:
		m.startAll() // pick up new encryption settings
	}
	m.changed()
	return nil
}

// ---------------------------------------------------------------- tunnels

func validateTarget(s string) error {
	h, p, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil || h == "" {
		return errors.New("target must be host:port")
	}
	if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		return errors.New("target port must be 1-65535")
	}
	return nil
}

func validatePort(s string) error {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err != nil || n < 1 || n > 65535 {
		return errors.New("port must be 1-65535")
	}
	return nil
}

func parseTunnelInput(proto, target, port string) (Tunnel, error) {
	if proto == "" {
		return Tunnel{}, errors.New("choose a protocol")
	}
	target = strings.TrimSpace(target)
	if err := validateTarget(target); err != nil {
		return Tunnel{}, err
	}
	if err := validatePort(port); err != nil {
		return Tunnel{}, err
	}
	n, _ := strconv.Atoi(strings.TrimSpace(port))
	return Tunnel{
		LocalPort:   strconv.Itoa(n),
		Protocol:    proto,
		Target:      target,
		Status:      statusActive,
		TargetID:    "",
		ActiveConns: "0",
	}, nil
}

func (m *Manager) indexByPort(port string) int {
	for i := range m.Tunnels {
		if m.Tunnels[i].LocalPort == port {
			return i
		}
	}
	return -1
}

func (m *Manager) AddTunnel(proto, target, port string) error {
	if !m.LoggedIn {
		return errors.New("sign in first")
	}
	t, err := parseTunnelInput(proto, target, port)
	if err != nil {
		return err
	}
	n, _ := strconv.Atoi(t.LocalPort)
	if !isPortFree(n, m.Tunnels) {
		return fmt.Errorf("local port %d is already in use", n)
	}
	t, err = m.checkDestinationPort(t)
	if err != nil {
		return err
	}
	if err = m.startRunner(t); err != nil {
		if _, rerr := m.removeDestinationPort(t); rerr != nil {
			// both failed — report both, bind error first
			return fmt.Errorf("could not listen on :%d: %w (rollback also failed: %v)", n, err, rerr)
		}
		return fmt.Errorf("could not listen on :%d: %w", n, err)
	}
	m.Tunnels = append(m.Tunnels, t)
	m.logf(LogOK, "Added %s tunnel :%s → %s (%s)", t.Protocol, t.LocalPort, t.Target, t.TargetID)
	m.changed()
	return nil
}
func (m *Manager) checkDestinationPort(t Tunnel) (Tunnel, error) {
	return m.validateDestinationPort(t, false)
}

func (m *Manager) removeDestinationPort(t Tunnel) (Tunnel, error) {
	return m.validateDestinationPort(t, true)
}
func (m *Manager) validateDestinationPort(t Tunnel, delete bool) (Tunnel, error) {

	jsonByte, err := json.Marshal(struct {
		Target   string `json:"target"`
		TargetID string `json:"target_id"`
	}{t.Target, t.TargetID})
	if err != nil {
		return t, err
	}
	var payload []byte
	key := m.session.Key[:]
	if m.Cfg.Encryption != protocol.EncryptionNone {
		enc, err := protocol.Encrypt(m.Cfg.Encryption, key, jsonByte)
		if err != nil {
			m.logf(LogError, "encrypt failed: %v", err)
			return t, err
		}
		payload = enc
	} else {
		payload = jsonByte
	}

	buf := make([]byte, 2+len(payload))
	buf[0] = byte(m.Cfg.Encryption) // EncryptedType
	buf[1] = byte(len(payload))     // length
	copy(buf[2:], payload)
	url := m.ProxyURL + "/check"
	method := http.MethodPost
	if delete {
		method = http.MethodDelete
	}
	req, err := http.NewRequest(method, url, bytes.NewReader(buf))
	if err != nil {
		return t, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Length", strconv.Itoa(len(buf))) // optional; Go sets it for *bytes.Reader
	req.Header.Set(common.SESSION_ID_KEY, m.session.ID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return t, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 300 {
		bodyBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			return t, fmt.Errorf("decode response: %w", err)
		}
		t.TargetID = string(bodyBytes)
	} else {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return t, fmt.Errorf("http %d: %s", resp.StatusCode, body)
	}
	return t, nil
}
func (m *Manager) UpdateTunnel(i int, proto, target, port string) error {
	if !m.LoggedIn {
		return errors.New("sign in first")
	}
	if i < 0 || i >= len(m.Tunnels) {
		return errors.New("no tunnel selected")
	}
	t, err := parseTunnelInput(proto, target, port)
	if err != nil {
		return err
	}
	old := m.Tunnels[i]
	if t.LocalPort != old.LocalPort {
		n, _ := strconv.Atoi(t.LocalPort)
		if !isPortFree(n, m.Tunnels) {
			return fmt.Errorf("local port %d is already in use", n)
		}
	}
	m.stopRunner(old.LocalPort)
	t, err = m.checkDestinationPort(t)
	if err != nil {
		return err
	}
	if err := m.startRunner(t); err != nil {
		_ = m.startRunner(old) // put the old tunnel back
		return fmt.Errorf("could not apply changes: %w", err)
	}

	m.Tunnels[i] = t
	m.logf(LogOK, "Updated tunnel :%s → %s", t.LocalPort, t.Target)
	m.changed()
	return nil
}

func (m *Manager) DeleteTunnel(i int) {
	if i < 0 || i >= len(m.Tunnels) {
		return
	}
	t := m.Tunnels[i]
	m.stopRunner(t.LocalPort)
	m.Tunnels = append(m.Tunnels[:i], m.Tunnels[i+1:]...)
	m.logf(LogInfo, "Removed tunnel :%s", t.LocalPort)
	m.changed()
	m.removeDestinationPort(t)
}

// ---------------------------------------------------------------- runners

func (m *Manager) startRunner(t Tunnel) error {
	port := t.LocalPort
	var sessionID string
	var sessionKey [32]byte
	if m.session != nil {
		sessionID, sessionKey = m.session.ID, m.session.Key
	}
	var r *TunnelRunner
	r, err := StartTunnel(TunnelConfig{
		LocalPort:  port,
		Backend:    m.Backend,
		SessionID:  sessionID,
		SessionKey: sessionKey,
		Encryption: m.Cfg.Encryption,
		Protocol:   strings.ToLower(t.Protocol),
		Target:     t.TargetID,
		TargetHost: t.Target,
	}, TunnelHooks{
		Unauthorized: func() {
			m.Dispatch(func() {
				if m.LoggedIn && m.runners[port] == r {
					m.logf(LogError, "Session expired or revoked — please sign in again")
					m.Logout()
				}
			})
		},
		// Called from background goroutines -> hop to the UI thread.
		Log: func(isErr bool, msg string) {
			m.Dispatch(func() {
				lvl := LogInfo
				if isErr {
					lvl = LogError
				}
				m.logf(lvl, "[:%s] %s", port, msg)
			})
		},
		ActiveConns: func(n int32) {
			m.Dispatch(func() {
				if m.runners[port] != r { // stale runner (stopped/replaced)
					return
				}
				if i := m.indexByPort(port); i >= 0 {
					m.Tunnels[i].ActiveConns = strconv.Itoa(int(n))
					m.changed()
				}
			})
		},
	})
	if err != nil {
		return err
	}
	m.runners[port] = r
	return nil
}

func (m *Manager) stopRunner(port string) {
	if r, ok := m.runners[port]; ok {
		r.Stop()
		delete(m.runners, port)
	}
}

func (m *Manager) stopAll() {
	for port := range m.runners {
		m.stopRunner(port)
	}
}

// startAll (re)starts every tunnel, e.g. after sign-in or an encryption change.
func (m *Manager) startAll() {
	for i := range m.Tunnels {
		m.stopRunner(m.Tunnels[i].LocalPort)
		m.Tunnels[i].ActiveConns = "0"
		if err := m.startRunner(m.Tunnels[i]); err != nil {
			m.Tunnels[i].Status = statusError
			m.logf(LogError, "Could not start :%s: %v", m.Tunnels[i].LocalPort, err)
		} else {
			m.Tunnels[i].Status = statusActive
		}
	}
}

// Shutdown stops everything; call when the app exits.
func (m *Manager) Shutdown() {
	if m.loginCancel != nil {
		m.loginCancel()
	}
	m.stopAll()
}
