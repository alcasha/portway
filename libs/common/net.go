package common

import (
	"crypto/tls"
	"net"
	"time"
)

func CheckPortFree(addr string) error {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	// Port is available, immediately release
	return listener.Close()
}
func CheckTLSPort(address string, timeout time.Duration, tlsConfig *tls.Config) bool {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", address, tlsConfig)
	if err != nil {
		return false
	}
	defer conn.Close()

	// Force the handshake to complete (DialWithDialer already does this,
	// but being explicit is harmless and makes intent clear).
	if err := conn.Handshake(); err != nil {
		return false
	}
	return true
}
func CheckPort(address string, timeout time.Duration) bool {
	// Pass the combined address string directly
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return false // Port is closed or unreachable
	}

	conn.Close()
	return true
}
