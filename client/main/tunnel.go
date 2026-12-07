package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alcasha/portway/libs/common"
	"github.com/alcasha/portway/libs/protocol"
)

// Tunnel represents a single active port forwarding route
type Tunnel struct {
	LocalPort   string `json:"-"`
	Protocol    string `json:"-"`
	Target      string `json:"target"`
	Status      string `json:"-"`
	ActiveConns string `json:"-"`
	TargetID    string `json:"target_id"`
}

// TunnelConfig replaces the -p / -h / -s / -t flags.
type TunnelConfig struct {
	LocalPort  string                       // -p
	Backend    *Backend                     // -h  (single backend host; tunnel connects to <host>/stream)
	SessionID  string                       // sent as X-Session-ID on the upgrade request
	SessionKey [32]byte                     // session key for frame encryption (not used yet)
	Encryption protocol.EncryptionAlgorithm // from Settings (EncryptionNone = off)
	Protocol   string                       // -s  (upgrade identifier: ssh, postgres, ...)
	Target     string                       // -t
	TargetHost string                       // -t
}

// TunnelHooks lets the GUI observe a runner. Both are called from
// background goroutines, so the GUI must wrap its work in fyne.Do.
type TunnelHooks struct {
	Log          func(isErr bool, msg string)
	ActiveConns  func(n int32)
	Unauthorized func() // server answered 401: session invalid/expired
}

type TunnelRunner struct {
	cfg    TunnelConfig
	hooks  TunnelHooks
	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc
	active atomic.Int32
}

// StartTunnel binds the local port and starts accepting connections.
// A bind failure ("address already in use") is returned synchronously.
func StartTunnel(cfg TunnelConfig, hooks TunnelHooks) (*TunnelRunner, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:"+cfg.LocalPort)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &TunnelRunner{cfg: cfg, hooks: hooks, ln: ln, ctx: ctx, cancel: cancel}
	r.logf(false, "Listening on :%s -> %s via %s (%s)", cfg.LocalPort, cfg.TargetHost, cfg.Backend.DialAddr, cfg.Protocol)
	go r.acceptLoop()
	return r, nil
}

// Stop closes the listener and tears down every live connection.
// Non-blocking, safe to call from the UI thread.
func (r *TunnelRunner) Stop() {
	r.cancel()
	_ = r.ln.Close()
}

func (r *TunnelRunner) logf(isErr bool, format string, args ...any) {
	if r.hooks.Log != nil {
		r.hooks.Log(isErr, fmt.Sprintf(format, args...))
	}
}

func (r *TunnelRunner) acceptLoop() {
	for {
		appConn, err := r.ln.Accept()
		if err != nil {
			if r.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			r.logf(true, "Failed to accept application connection: %v", err)
			continue
		}
		go r.handle(appConn)
	}
}

func (r *TunnelRunner) notifyConns(n int32) {
	if r.hooks.ActiveConns != nil {
		r.hooks.ActiveConns(n)
	}
}

func (r *TunnelRunner) handle(appConn net.Conn) {
	r.notifyConns(r.active.Add(1))
	defer func() { r.notifyConns(r.active.Add(-1)) }()
	defer appConn.Close()

	// Unblock everything if the tunnel is stopped from the GUI.
	stop := context.AfterFunc(r.ctx, func() { _ = appConn.Close() })
	defer stop()

	r.session(appConn)
}

// sleep returns false if the runner was stopped while waiting.
func (r *TunnelRunner) sleep(d time.Duration) bool {
	select {
	case <-r.ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// frameSender is whatever protocol.NewFrameWriter returns.
type frameSender interface {
	WriteFrame(protocol.Frame, []byte) error
}

// Both pump goroutines write frames (data, and pongs), so serialize them.
type lockedWriter struct {
	mu sync.Mutex
	w  frameSender
}

func (l *lockedWriter) WriteFrame(f protocol.Frame, key []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.WriteFrame(f, key)
}

// session is the old handleClientTunnel, made cancellable.
func (r *TunnelRunner) session(appConn net.Conn) {
	b := r.cfg.Backend
	targetAddr, _ := r.cfg.Target, r.cfg.Protocol

	for {
		if r.ctx.Err() != nil {
			return
		}
		r.logf(false, "Attempting to establish tunnel to %s...", b.DialAddr)

		serverConn, err := b.Dial(r.ctx, 60*time.Second)
		if err != nil {
			r.logf(true, "Server connection failed: %v. Retrying in 5s...", err)
			if !r.sleep(5 * time.Second) {
				return
			}
			continue
		}

		// Close the server side too when the runner is stopped.
		stopSrv := context.AfterFunc(r.ctx, func() { _ = serverConn.Close() })

		retry := func(format string, args ...any) bool {
			stopSrv()
			serverConn.Close()
			r.logf(true, format, args...)
			return r.sleep(5 * time.Second)
		}
		key := r.cfg.SessionKey[:]
		_ = serverConn.SetDeadline(time.Now().Add(60 * time.Second)) // handshake only
		bufrw := bufio.NewReadWriter(bufio.NewReader(serverConn), bufio.NewWriter(serverConn))
		bufrw.WriteString("GET /stream HTTP/1.1\r\n")
		bufrw.WriteString("Host: ")
		bufrw.WriteString(b.Hostname)
		bufrw.WriteString("\r\n")
		bufrw.WriteString("Upgrade: ")
		bufrw.WriteString("websocket")
		bufrw.WriteString("\r\n")
		bufrw.WriteString("Connection: Upgrade\r\n")
		bufrw.WriteString(common.WEBSOCKET_SESSION_ID_KEY + ": ")
		bufrw.WriteString(r.cfg.SessionID)
		bufrw.WriteString("\r\n")
		bufrw.WriteString(common.STREAM_ID_KEY + ": ")
		bufrw.WriteString(targetAddr)
		bufrw.WriteString("\r\n\r\n")
		if err := bufrw.Flush(); err != nil {
			if !retry("Handshake dispatch failed: %v. Reconnecting...", err) {
				return
			}
			continue
		}
		resp, err := http.ReadResponse(bufrw.Reader, &http.Request{Method: "GET"})
		if err != nil {
			if !retry("Failed to read server response: %v. Reconnecting...", err) {
				return
			}
			continue
		}
		if resp.StatusCode == http.StatusUnauthorized {
			resp.Body.Close()
			stopSrv()
			serverConn.Close()
			r.logf(true, "Server rejected the session (HTTP 401)")
			if r.hooks.Unauthorized != nil {
				r.hooks.Unauthorized()
			}
			return
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			bodyBytes, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if !retry("Server rejected connection upgrade! Status code: %d Body: %s. Reconnecting...",
				resp.StatusCode, string(bodyBytes)) {
				return
			}
			continue
		}
		resp.Body.Close()
		_ = serverConn.SetDeadline(time.Time{}) // clear handshake deadline

		r.logf(false, "Tunnel established successfully!")

		frameWriter := &lockedWriter{w: protocol.NewFrameWriter(serverConn)}
		errChan := make(chan error, 2)

		// Direction 1: local app -> tunnel server
		go func() {
			buf := make([]byte, 32*1024)
			for {
				n, err := appConn.Read(buf)
				if n > 0 {
					payload := append([]byte(nil), buf[:n]...)
					if writeErr := frameWriter.WriteFrame(protocol.Frame{
						Type:       protocol.TypeData,
						Encryption: r.cfg.Encryption,
						StreamID:   1,
						Payload:    payload,
					}, key); writeErr != nil {
						errChan <- writeErr
						return
					}
				}
				if err != nil {
					if err == io.EOF {
						_ = frameWriter.WriteFrame(protocol.Frame{Type: protocol.TypeFIN, StreamID: 1}, key)
						errChan <- nil
					} else {
						errChan <- err
					}
					return
				}
			}
		}()

		// Direction 2: tunnel server -> local app
		go func() {
			for {
				frame, err := protocol.ReadFrame(bufrw.Reader, key)
				if err != nil {
					errChan <- err
					return
				}
				if frame.StreamID != 1 {
					errChan <- fmt.Errorf("unexpected stream ID: %d", frame.StreamID)
					return
				}
				switch frame.Type {
				case protocol.TypeData:
					if err := protocol.WriteFull(appConn, frame.Payload); err != nil {
						errChan <- err
						return
					}
				case protocol.TypeIdleTimeout:
					r.logf(false, "Tunnel closed by server: idle timeout")
					errChan <- nil
					return
				case protocol.TypeFIN, protocol.TypeClose:
					errChan <- nil
					return
				case protocol.TypePing:
					if err := frameWriter.WriteFrame(protocol.Frame{
						Type:     protocol.TypePong,
						StreamID: frame.StreamID,
						Payload:  frame.Payload,
					}, key); err != nil {
						errChan <- err
						return
					}
				case protocol.TypePong:
					// Heartbeat acknowledged.
				case protocol.TypeError:
					errChan <- fmt.Errorf("server protocol error: %s", string(frame.Payload))
					return
				default:
					errChan <- fmt.Errorf("unexpected frame type: %02x", frame.Type)
					return
				}
			}
		}()

		pipeErr := <-errChan

		stopSrv()
		_ = serverConn.Close()
		_ = appConn.Close()

		switch {
		case r.ctx.Err() != nil:
			r.logf(false, "Tunnel stopped")
		case pipeErr != nil:
			r.logf(true, "Tunnel terminated: %v", pipeErr)
		default:
			r.logf(false, "Tunnel closed")
		}
		return
	}
}
