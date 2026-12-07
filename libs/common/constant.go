package common

import (
	"strings"
	"sync"
	"time"

	"github.com/alcasha/portway/libs/protocol"
)

type SupportedProtocols int

const (
	// Unknown stands for an uninitialized or invalid protocol (Go zero-value fallback)
	Unknown SupportedProtocols = iota
	SSH
	POSTGRESQL
	MYSQL
	HTTP
	CUSTOM
)
const (
	SESSION_ID_KEY           = "X-Session-ID"
	WEBSOCKET_SESSION_ID_KEY = "X-Session-Key"
	STREAM_ID_KEY            = "X-Stream-ID"
)

// Session represents one authenticated tunnel session.
type Session struct {
	ID                string    `json:"id"`
	Key               [32]byte  `json:"key"`
	UserID            string    `json:"user_id"`
	ClientIP          string    `json:"client_ip"`
	CreatedAt         time.Time `json:"created_at"`
	AbsoluteExpiresAt time.Time `json:"absolute_expires_at"`
	IdleExpiresAt     time.Time `json:"idle_expires_at"`
	Encrypted         protocol.EncryptionAlgorithm
	connMu            sync.RWMutex      // guards Connection only
	Connection        map[string]string `json:"-"`
}

func (s *Session) UpdateConnection(k, v string) bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if _, ok := s.Connection[k]; !ok {
		return false
	}
	s.Connection[k] = v
	return true
}
func (s *Session) SetConnection(k, v string) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.Connection == nil { // defensive; should be initialized at Create
		s.Connection = make(map[string]string)
	}
	s.Connection[k] = v
}

func (s *Session) GetConnection(k string) (string, bool) {
	s.connMu.RLock()
	defer s.connMu.RUnlock()
	v, ok := s.Connection[k]
	return v, ok
}

func (s *Session) DeleteConnection(k string) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	delete(s.Connection, k) // safe on nil map
}
func (p SupportedProtocols) String() string {
	names := [...]string{
		"unknown",
		"ssh",
		"postgresql",
		"mysql",
		"http",
		"custom",
	}

	if p < 0 || int(p) >= len(names) {
		return "unknown"
	}
	return names[p]
}
func ParseProtocol(headerVal string) SupportedProtocols {
	// Cleans up the string and makes it case-insensitive
	switch strings.ToLower(strings.TrimSpace(headerVal)) {
	case "ssh":
		return SSH
	case "postgresql", "postgres":
		return POSTGRESQL
	case "mysql":
		return MYSQL
	case "http":
		return HTTP
	case "custom-protocol-name": // Replace with your actual CustomProtocol string
		return CUSTOM
	default:
		return Unknown
	}
}
