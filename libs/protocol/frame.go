package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

const (
	Magic      uint16 = 0x4854 // "HT"
	Version    byte   = 1
	HeaderSize        = 16
	MaxPayload        = 64 * 1024
)

const (
	TypeData         byte = 0x01
	TypeFIN          byte = 0x02
	TypeClose        byte = 0x03
	TypePing         byte = 0x04
	TypePong         byte = 0x05
	TypeError        byte = 0x06
	TypeOpen         byte = 0x07
	TypeWindowUpdate byte = 0x08
	TypeIdleTimeout  byte = 0x09
)

type EncryptionAlgorithm byte

const (
	EncryptionNone             EncryptionAlgorithm = 0x00
	EncryptionAES256GCM        EncryptionAlgorithm = 0x01
	EncryptionChaCha20Poly1305 EncryptionAlgorithm = 0x02
)

const (
	FlagCompressed uint16 = 1 << 0
	FlagFinal      uint16 = 1 << 1
)

var (
	ErrInvalidMagic      = errors.New("invalid frame magic")
	ErrInvalidVersion    = errors.New("unsupported protocol version")
	ErrInvalidType       = errors.New("unknown frame type")
	ErrInvalidEncryption = errors.New("unsupported encryption algorithm")
	ErrInvalidFlags      = errors.New("unsupported frame flags")
	ErrInvalidReserved   = errors.New("reserved field must be zero")
	ErrFrameTooLarge     = errors.New("frame payload exceeds limit")
	ErrInvalidLength     = errors.New("frame length mismatch")
)

type Frame struct {
	Type       byte
	Flags      uint16
	Encryption EncryptionAlgorithm
	StreamID   uint32
	Payload    []byte
}
type FrameWriter struct {
	conn net.Conn
	mu   sync.Mutex
}

func NewFrameWriter(conn net.Conn) *FrameWriter {
	return &FrameWriter{
		conn: conn,
	}
}

// // Encode serializes one complete frame into bytes.
// func Encode(f Frame, key []byte) ([]byte, error) {
// 	if !validType(f.Type) {
// 		return nil, ErrInvalidType
// 	}
// 	if !validEncryption(f.Encryption) {
// 		return nil, ErrInvalidEncryption
// 	}
// 	if f.Flags & ^uint16(FlagCompressed|FlagFinal) != 0 {
// 		return nil, ErrInvalidFlags
// 	}
// 	if len(f.Payload) > MaxPayload {
// 		return nil, ErrFrameTooLarge
// 	}

// 	buf := make([]byte, HeaderSize+len(f.Payload))

// 	binary.BigEndian.PutUint16(buf[0:2], Magic)
// 	buf[2] = Version
// 	buf[3] = f.Type
// 	binary.BigEndian.PutUint16(buf[4:6], f.Flags)
// 	buf[6] = byte(f.Encryption)
// 	buf[7] = 0 // Reserved
// 	binary.BigEndian.PutUint32(buf[8:12], f.StreamID)
// 	binary.BigEndian.PutUint32(buf[12:16], uint32(len(f.Payload)))

// 	copy(buf[HeaderSize:], f.Payload)

//		return buf, nil
//	}
func Encode(f Frame, key []byte) ([]byte, error) {
	if !validType(f.Type) {
		return nil, ErrInvalidType
	}
	if !validEncryption(f.Encryption) {
		return nil, ErrInvalidEncryption
	}
	if f.Flags & ^uint16(FlagCompressed|FlagFinal) != 0 {
		return nil, ErrInvalidFlags
	}
	if len(f.Payload) > MaxPayload {
		return nil, ErrFrameTooLarge
	}

	var payloadBytes []byte
	var err error

	// 1. Encrypt the payload if an encryption algorithm is specified
	if f.Encryption != EncryptionNone {
		payloadBytes, err = Encrypt(f.Encryption, key, f.Payload)
		if err != nil {
			return nil, err
		}
	} else {
		// If no encryption, use the raw payload as-is
		payloadBytes = f.Payload
	}

	// 2. Allocate buffer using the length of the *final* payload (ciphertext or plaintext)
	buf := make([]byte, HeaderSize+len(payloadBytes))

	binary.BigEndian.PutUint16(buf[0:2], Magic)
	buf[2] = Version
	buf[3] = f.Type
	binary.BigEndian.PutUint16(buf[4:6], f.Flags)
	buf[6] = byte(f.Encryption)
	buf[7] = 0 // Reserved
	binary.BigEndian.PutUint32(buf[8:12], f.StreamID)

	// 3. Write the actual length of the bytes going onto the wire (ciphertext length if encrypted)
	binary.BigEndian.PutUint32(buf[12:16], uint32(len(payloadBytes)))

	copy(buf[HeaderSize:], payloadBytes)

	return buf, nil
}

// Decode parses exactly one complete frame.
// Trailing bytes are rejected.
func Decode(data, key []byte) (Frame, error) {
	var f Frame

	if len(data) < HeaderSize {
		return f, io.ErrUnexpectedEOF
	}

	if binary.BigEndian.Uint16(data[0:2]) != Magic {
		return f, ErrInvalidMagic
	}
	if data[2] != Version {
		return f, ErrInvalidVersion
	}
	if !validType(data[3]) {
		return f, ErrInvalidType
	}

	flags := binary.BigEndian.Uint16(data[4:6])
	if flags & ^uint16(FlagCompressed|FlagFinal) != 0 {
		return f, ErrInvalidFlags
	}

	encryption := EncryptionAlgorithm(data[6])
	if !validEncryption(encryption) {
		return f, ErrInvalidEncryption
	}
	if data[7] != 0 {
		return f, ErrInvalidReserved
	}

	streamID := binary.BigEndian.Uint32(data[8:12])
	payloadLen := binary.BigEndian.Uint32(data[12:16])

	if payloadLen > MaxPayload {
		return f, ErrFrameTooLarge
	}

	expectedLen := HeaderSize + int(payloadLen)
	if len(data) != expectedLen {
		return f, ErrInvalidLength
	}

	// payload := make([]byte, int(payloadLen))
	// if encryption != EncryptionNone {
	// 	payload, err = crypto.Decrypt(encryption, payload, key)
	// }
	// copy(payload, data[HeaderSize:])

	// f = Frame{
	// 	Type:       data[3],
	// 	Flags:      flags,
	// 	Encryption: encryption,
	// 	StreamID:   streamID,
	// 	Payload:    payload,
	// }

	// return f, nil
	// 1. Isolate the encrypted/raw payload bytes from the packet frame
	encryptedPayload := data[HeaderSize:expectedLen]

	var payload []byte
	var err error

	if encryption != EncryptionNone {
		payload, err = Decrypt(encryption, key, encryptedPayload)
		if err != nil {
			return f, err // Returns error if authentication tag fails or decryption breaks
		}
	} else {
		payload = make([]byte, len(encryptedPayload))
		copy(payload, encryptedPayload)
	}

	f = Frame{
		Type:       data[3],
		Flags:      flags,
		Encryption: encryption,
		StreamID:   streamID,
		Payload:    payload,
	}

	return f, nil
}

// ReadFrame reads one frame from a stream such as net.Conn.
// It handles fragmented TCP reads correctly.
func ReadFrame(r io.Reader, key []byte) (Frame, error) {
	var header [HeaderSize]byte

	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Frame{}, err
	}

	payloadLen := binary.BigEndian.Uint32(header[12:16])
	if payloadLen > MaxPayload {
		return Frame{}, ErrFrameTooLarge
	}

	data := make([]byte, HeaderSize+int(payloadLen))
	copy(data, header[:])

	if payloadLen > 0 {
		if _, err := io.ReadFull(r, data[HeaderSize:]); err != nil {
			return Frame{}, err
		}
	}

	return Decode(data, key)
}

func validType(t byte) bool {
	switch t {
	case TypeData, TypeFIN, TypeClose, TypePing,
		TypePong, TypeError, TypeOpen, TypeWindowUpdate,
		TypeIdleTimeout:
		return true
	default:
		return false
	}
}

func validEncryption(e EncryptionAlgorithm) bool {
	switch e {
	case EncryptionNone, EncryptionAES256GCM,
		EncryptionChaCha20Poly1305:
		return true
	default:
		return false
	}
}

func (f Frame) String() string {
	return fmt.Sprintf(
		"Frame{type=%02x encryption=%02x stream=%d payload=%d}",
		f.Type, byte(f.Encryption), f.StreamID, len(f.Payload),
	)
}

func (w *FrameWriter) WriteFrame(f Frame, key []byte) error {
	data, err := Encode(f, key)
	if err != nil {
		return err
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	for len(data) > 0 {
		n, err := w.conn.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}

	return nil
}

func WriteFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
