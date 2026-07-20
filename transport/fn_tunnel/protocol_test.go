package fntunnel

import (
	"bytes"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	f := Frame{Type: TypeOpen, StreamID: 7, Payload: EncodeOpen("tcp", "example.com:443")}
	raw, err := EncodeBytes(f)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != f.Type || got.StreamID != f.StreamID || string(got.Payload) != string(f.Payload) {
		t.Fatalf("mismatch: %+v vs %+v", got, f)
	}
}

func TestBatchRoundTrip(t *testing.T) {
	in := []Frame{
		{Type: TypeAuth, Payload: []byte("anon")},
		{Type: TypeData, StreamID: 1, Payload: []byte("hello")},
	}
	raw, err := EncodeBatch(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeBatch(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("len=%d", len(out))
	}
	if out[1].StreamID != 1 || string(out[1].Payload) != "hello" {
		t.Fatalf("%+v", out[1])
	}
}

func TestCryptoSealAuth(t *testing.T) {
	box, err := NewBox("test-token")
	if err != nil {
		t.Fatal(err)
	}
	proof, err := box.SealAuth()
	if err != nil {
		t.Fatal(err)
	}
	// open via Seal path
	plain, err := box.Open(proof)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(plain, []byte(authPlain)) {
		t.Fatalf("bad auth plain: %q", plain)
	}
	// data seal
	sealed, err := box.Seal([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	open, err := box.Open(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if string(open) != "payload" {
		t.Fatal(string(open))
	}
}
