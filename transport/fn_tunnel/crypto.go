package fntunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	// Overhead is nonce(12) + tag(16) added to every sealed blob.
	Overhead = 12 + 16

	authPlain = "fn-tunnel-auth-v1"
	kdfLabel  = "fn-tunnel-payload-v1|"
)

// Box is a symmetric AEAD used by both client and server.
type Box struct {
	aead cipher.AEAD
}

// NewBox derives an AES-256-GCM key from the shared token.
func NewBox(token string) (*Box, error) {
	if token == "" {
		return nil, errors.New("fn-tunnel: empty token")
	}
	sum := sha256.Sum256([]byte(kdfLabel + token))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Seal encrypts plaintext. Output: nonce || ciphertext+tag.
func (b *Box) Seal(plain []byte) ([]byte, error) {
	if b == nil || b.aead == nil {
		return plain, nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return b.aead.Seal(nonce, nonce, plain, nil), nil
}

// Open decrypts a Seal() blob.
func (b *Box) Open(sealed []byte) ([]byte, error) {
	if b == nil || b.aead == nil {
		return sealed, nil
	}
	ns := b.aead.NonceSize()
	if len(sealed) < ns+b.aead.Overhead() {
		return nil, errors.New("fn-tunnel: sealed blob too short")
	}
	nonce, ct := sealed[:ns], sealed[ns:]
	return b.aead.Open(nil, nonce, ct, nil)
}

// SealAuth builds an auth proof that does not put the raw token on the wire.
func (b *Box) SealAuth() ([]byte, error) {
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixMilli()))
	plain := append([]byte(authPlain), ts[:]...)
	return b.Seal(plain)
}

// ShouldSeal reports whether this frame type's payload is encrypted after handshake.
func ShouldSeal(frameType uint8) bool {
	switch frameType {
	case TypeAuth, TypeAuthOK, TypeAuthFail:
		return false
	default:
		return true
	}
}

// sealFrame returns a frame with sealed payload when needed.
func sealFrame(box *Box, f Frame) (Frame, error) {
	if box != nil && ShouldSeal(f.Type) {
		sealed, err := box.Seal(f.Payload)
		if err != nil {
			return f, err
		}
		f.Payload = sealed
	}
	return f, nil
}

// openFrame decrypts sealed payload when needed.
func openFrame(box *Box, f Frame) (Frame, error) {
	if box != nil && ShouldSeal(f.Type) {
		plain, err := box.Open(f.Payload)
		if err != nil {
			return f, fmt.Errorf("fn-tunnel: open payload: %w", err)
		}
		f.Payload = plain
	}
	return f, nil
}
