// Package fntunnel implements the FN Tunnel client protocol
// used by fn-tunnel server (WSS long connection and HTTPS POST polling).
package fntunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	Magic      uint16 = 0x4654 // "FT"
	Version    uint8  = 1
	HeaderSize        = 12
	MaxPayload        = 1 << 20 // 1 MiB
)

// Frame types.
const (
	TypeAuth     uint8 = 0x01
	TypeAuthOK   uint8 = 0x02
	TypeAuthFail uint8 = 0x03
	TypeOpen     uint8 = 0x10
	TypeOpenOK   uint8 = 0x11
	TypeOpenFail uint8 = 0x12
	TypeData     uint8 = 0x20
	TypeClose    uint8 = 0x21
	TypePing     uint8 = 0x30
	TypePong     uint8 = 0x31
)

var (
	ErrBadMagic   = errors.New("fn-tunnel: bad magic")
	ErrBadVersion = errors.New("fn-tunnel: unsupported version")
	ErrTooLarge   = errors.New("fn-tunnel: payload too large")
)

// Frame is one protocol message.
type Frame struct {
	Type     uint8
	StreamID uint32
	Payload  []byte
}

// Encode writes a complete frame to w.
func Encode(w io.Writer, f Frame) error {
	if len(f.Payload) > MaxPayload {
		return ErrTooLarge
	}
	var hdr [HeaderSize]byte
	binary.BigEndian.PutUint16(hdr[0:2], Magic)
	hdr[2] = Version
	hdr[3] = f.Type
	binary.BigEndian.PutUint32(hdr[4:8], f.StreamID)
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(f.Payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(f.Payload) == 0 {
		return nil
	}
	_, err := w.Write(f.Payload)
	return err
}

// EncodeBytes encodes a frame to a single buffer (one WS binary message).
func EncodeBytes(f Frame) ([]byte, error) {
	if len(f.Payload) > MaxPayload {
		return nil, ErrTooLarge
	}
	buf := make([]byte, HeaderSize+len(f.Payload))
	binary.BigEndian.PutUint16(buf[0:2], Magic)
	buf[2] = Version
	buf[3] = f.Type
	binary.BigEndian.PutUint32(buf[4:8], f.StreamID)
	binary.BigEndian.PutUint32(buf[8:12], uint32(len(f.Payload)))
	copy(buf[HeaderSize:], f.Payload)
	return buf, nil
}

// Decode reads one complete frame from r.
func Decode(r io.Reader) (Frame, error) {
	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	if binary.BigEndian.Uint16(hdr[0:2]) != Magic {
		return Frame{}, ErrBadMagic
	}
	if hdr[2] != Version {
		return Frame{}, fmt.Errorf("%w: got %d", ErrBadVersion, hdr[2])
	}
	length := binary.BigEndian.Uint32(hdr[8:12])
	if length > MaxPayload {
		return Frame{}, ErrTooLarge
	}
	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}
	return Frame{
		Type:     hdr[3],
		StreamID: binary.BigEndian.Uint32(hdr[4:8]),
		Payload:  payload,
	}, nil
}

// EncodeOpen builds TypeOpen payload: network\0address
func EncodeOpen(network, address string) []byte {
	b := make([]byte, 0, len(network)+1+len(address))
	b = append(b, network...)
	b = append(b, 0)
	b = append(b, address...)
	return b
}

// EncodeBatch concatenates multiple frames.
func EncodeBatch(frames []Frame) ([]byte, error) {
	var total int
	encoded := make([][]byte, 0, len(frames))
	for _, f := range frames {
		b, err := EncodeBytes(f)
		if err != nil {
			return nil, err
		}
		encoded = append(encoded, b)
		total += len(b)
	}
	out := make([]byte, 0, total)
	for _, b := range encoded {
		out = append(out, b...)
	}
	return out, nil
}

// DecodeBatch parses zero or more consecutive frames.
func DecodeBatch(data []byte) ([]Frame, error) {
	if len(data) == 0 {
		return nil, nil
	}
	r := &bytesReader{b: data}
	var out []Frame
	for r.remaining() > 0 {
		f, err := Decode(r)
		if err != nil {
			if err == io.EOF {
				break
			}
			return out, fmt.Errorf("fn-tunnel: batch decode: %w", err)
		}
		out = append(out, f)
	}
	return out, nil
}

type bytesReader struct {
	b []byte
	i int
}

func (r *bytesReader) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}

func (r *bytesReader) remaining() int {
	return len(r.b) - r.i
}
