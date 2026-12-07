package agentmux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	TypeOpen    byte = 0x01
	TypeOpenOK  byte = 0x02
	TypeOpenErr byte = 0x03
	TypeData    byte = 0x04
	TypeClose   byte = 0x05
	TypePing    byte = 0x06
	TypePong    byte = 0x07

	maxFramePayload = 64 * 1024
	maxWriteChunk   = 32 * 1024
	headerSize      = 9 // 1B type + 4B streamID + 4B length
)

var (
	ErrSessionClosed = errors.New("agentmux: session closed")
	ErrStreamClosed  = errors.New("agentmux: stream closed")
)

type frame struct {
	typ      byte
	streamID uint32
	payload  []byte
}

// Session multiplexes bidirectional streams over a single persistent net.Conn (e.g. mTLS).
type Session struct {
	conn net.Conn

	writeMu sync.Mutex

	mu          sync.Mutex
	streams     map[uint32]*Stream
	pendingOpen map[uint32]chan error
	closed      bool

	nextID atomic.Uint32
	done   chan struct{}
}

// NewSession wraps conn in a multiplexed Session and starts its background read loop.
// isServer determines stream ID parity (odd for server-initiated, even for client-initiated).
func NewSession(conn net.Conn, isServer bool) *Session {
	s := &Session{
		conn:        conn,
		streams:     make(map[uint32]*Stream),
		pendingOpen: make(map[uint32]chan error),
		done:        make(chan struct{}),
	}
	if isServer {
		s.nextID.Store(1)
	} else {
		s.nextID.Store(2)
	}
	return s
}

// Done returns a channel that is closed when the underlying connection terminates.
func (s *Session) Done() <-chan struct{} {
	return s.done
}

// Close closes the session and all active streams.
func (s *Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	for _, st := range s.streams {
		st.closeLocal(false)
	}
	s.streams = make(map[uint32]*Stream)
	for id, ch := range s.pendingOpen {
		select {
		case ch <- ErrSessionClosed:
		default:
		}
		delete(s.pendingOpen, id)
	}
	s.mu.Unlock()

	select {
	case <-s.done:
	default:
		close(s.done)
	}
	return s.conn.Close()
}

// StartReader runs the read loop in the background (for the server side, which calls OpenStream).
func (s *Session) StartReader() {
	go func() {
		_ = s.Serve(nil)
	}()
}

// Ping sends a keepalive ping frame.
func (s *Session) Ping() error {
	return s.writeFrame(TypePing, 0, nil)
}

// OpenStream opens a new multiplexed stream to target on the remote peer.
func (s *Session) OpenStream(ctx context.Context, target string) (net.Conn, error) {
	if len(target) > maxFramePayload {
		return nil, fmt.Errorf("target address too long")
	}

	id := s.nextID.Add(2) - 2
	st := newStream(s, id)
	openCh := make(chan error, 1)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrSessionClosed
	}
	s.streams[id] = st
	s.pendingOpen[id] = openCh
	s.mu.Unlock()

	if err := s.writeFrame(TypeOpen, id, []byte(target)); err != nil {
		s.removeStream(id)
		return nil, err
	}

	select {
	case err := <-openCh:
		if err != nil {
			s.removeStream(id)
			return nil, err
		}
		return st, nil
	case <-ctx.Done():
		s.removeStream(id)
		_ = s.writeFrame(TypeClose, id, nil)
		return nil, ctx.Err()
	case <-s.done:
		s.removeStream(id)
		return nil, ErrSessionClosed
	}
}

// Serve runs the frame dispatch loop. When onOpen is non-nil (agent side), incoming
// TypeOpen requests invoke onOpen(stream, target) in a new goroutine.
func (s *Session) Serve(onOpen func(stream net.Conn, target string)) error {
	defer func() {
		_ = s.Close()
	}()

	for {
		f, err := s.readFrame()
		if err != nil {
			return err
		}

		switch f.typ {
		case TypePing:
			if err := s.writeFrame(TypePong, f.streamID, f.payload); err != nil {
				return err
			}

		case TypePong:
			// Keepalive response.

		case TypeOpen:
			target := string(f.payload)
			if onOpen == nil {
				_ = s.writeFrame(TypeOpenErr, f.streamID, []byte("incoming streams not supported"))
				continue
			}
			st := newStream(s, f.streamID)
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				return ErrSessionClosed
			}
			s.streams[f.streamID] = st
			s.mu.Unlock()

			go onOpen(st, target)

		case TypeOpenOK:
			s.mu.Lock()
			ch := s.pendingOpen[f.streamID]
			delete(s.pendingOpen, f.streamID)
			s.mu.Unlock()
			if ch != nil {
				ch <- nil
			}

		case TypeOpenErr:
			s.mu.Lock()
			ch := s.pendingOpen[f.streamID]
			delete(s.pendingOpen, f.streamID)
			s.mu.Unlock()
			if ch != nil {
				msg := string(f.payload)
				if msg == "" {
					msg = "remote dial failed"
				}
				ch <- errors.New(msg)
			}

		case TypeData:
			s.mu.Lock()
			st := s.streams[f.streamID]
			s.mu.Unlock()
			if st != nil {
				st.pushData(f.payload)
			}

		case TypeClose:
			s.mu.Lock()
			st := s.streams[f.streamID]
			delete(s.streams, f.streamID)
			s.mu.Unlock()
			if st != nil {
				st.closeLocal(false)
			}
		}
	}
}

// AcceptOpenOK / AcceptOpenErr are called by the agent's onOpen handler after dialing the target.
func (s *Session) AcceptOpenOK(streamID uint32) error {
	return s.writeFrame(TypeOpenOK, streamID, nil)
}

func (s *Session) AcceptOpenErr(streamID uint32, err error) error {
	s.removeStream(streamID)
	msg := "dial failed"
	if err != nil {
		msg = err.Error()
	}
	return s.writeFrame(TypeOpenErr, streamID, []byte(msg))
}

func (s *Session) removeStream(id uint32) {
	s.mu.Lock()
	delete(s.streams, id)
	delete(s.pendingOpen, id)
	s.mu.Unlock()
}

func (s *Session) readFrame() (frame, error) {
	var hdr [headerSize]byte
	if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
		return frame{}, err
	}
	typ := hdr[0]
	streamID := binary.BigEndian.Uint32(hdr[1:5])
	length := binary.BigEndian.Uint32(hdr[5:9])
	if length > maxFramePayload {
		return frame{}, fmt.Errorf("frame payload too large: %d", length)
	}
	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(s.conn, payload); err != nil {
			return frame{}, err
		}
	}
	return frame{typ: typ, streamID: streamID, payload: payload}, nil
}

func (s *Session) writeFrame(typ byte, streamID uint32, payload []byte) error {
	if len(payload) > maxFramePayload {
		return fmt.Errorf("payload exceeds max frame size (%d > %d)", len(payload), maxFramePayload)
	}
	var hdr [headerSize]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:5], streamID)
	binary.BigEndian.PutUint32(hdr[5:9], uint32(len(payload)))

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if err := writeFull(s.conn, hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if err := writeFull(s.conn, payload); err != nil {
			return err
		}
	}
	return nil
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// Stream implements net.Conn over a multiplexed Session.
type Stream struct {
	sess   *Session
	id     uint32
	notify chan struct{}

	mu           sync.Mutex
	buf          bytes.Buffer
	closed       bool
	readDeadline time.Time
}

func newStream(sess *Session, id uint32) *Stream {
	return &Stream{
		sess:   sess,
		id:     id,
		notify: make(chan struct{}, 1),
	}
}

func (st *Stream) ID() uint32 {
	return st.id
}

func (st *Stream) pushData(data []byte) {
	st.mu.Lock()
	if !st.closed && len(data) > 0 {
		_, _ = st.buf.Write(data)
	}
	st.mu.Unlock()
	select {
	case st.notify <- struct{}{}:
	default:
	}
}

func (st *Stream) Read(p []byte) (int, error) {
	for {
		st.mu.Lock()
		if st.buf.Len() > 0 {
			n, err := st.buf.Read(p)
			st.mu.Unlock()
			return n, err
		}
		if st.closed {
			st.mu.Unlock()
			return 0, io.EOF
		}
		deadline := st.readDeadline
		st.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !deadline.IsZero() {
			wait := time.Until(deadline)
			if wait <= 0 {
				return 0, osTimeoutError{}
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case <-st.notify:
			if timer != nil {
				timer.Stop()
			}
		case <-st.sess.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, io.EOF
		case <-timerCh:
			return 0, osTimeoutError{}
		}
	}
}

func (st *Stream) Write(p []byte) (int, error) {
	st.mu.Lock()
	closed := st.closed
	st.mu.Unlock()
	if closed {
		return 0, ErrStreamClosed
	}

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxWriteChunk {
			chunk = chunk[:maxWriteChunk]
		}
		if err := st.sess.writeFrame(TypeData, st.id, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (st *Stream) Close() error {
	return st.closeLocal(true)
}

func (st *Stream) closeLocal(sendFrame bool) error {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return nil
	}
	st.closed = true
	st.mu.Unlock()

	select {
	case st.notify <- struct{}{}:
	default:
	}

	if sendFrame {
		st.sess.removeStream(st.id)
		_ = st.sess.writeFrame(TypeClose, st.id, nil)
	}
	return nil
}

func (st *Stream) LocalAddr() net.Addr  { return st.sess.conn.LocalAddr() }
func (st *Stream) RemoteAddr() net.Addr { return st.sess.conn.RemoteAddr() }
func (st *Stream) SetDeadline(t time.Time) error {
	return st.SetReadDeadline(t)
}
func (st *Stream) SetReadDeadline(t time.Time) error {
	st.mu.Lock()
	st.readDeadline = t
	st.mu.Unlock()
	select {
	case st.notify <- struct{}{}:
	default:
	}
	return nil
}
func (st *Stream) SetWriteDeadline(t time.Time) error { return nil }

type osTimeoutError struct{}

func (osTimeoutError) Error() string   { return "i/o timeout" }
func (osTimeoutError) Timeout() bool   { return true }
func (osTimeoutError) Temporary() bool { return true }
