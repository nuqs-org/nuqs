// Tests authenticated SSH framing with independently constructed RFC 5647 packets.
package sshprobe

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"testing"
)

// gcmFixture uses the standard library directly, without the transport writer.
func gcmFixture(padding byte) []byte {
	block, _ := aes.NewCipher(make([]byte, 16))
	aead, _ := cipher.NewGCM(block)
	header := binary.BigEndian.AppendUint32(nil, 16)
	body := make([]byte, 16)
	body[0], body[1] = padding, msgIgnore
	return aead.Seal(header, make([]byte, 12), body, header)
}

func gcmReader(data []byte) *conn {
	c := &conn{r: bufio.NewReader(bytes.NewReader(data))}
	c.in.setGCM(make([]byte, 12), make([]byte, 16))
	return c
}

func TestGCMRejectsMalformedPackets(t *testing.T) {
	valid := gcmFixture(14)
	if got, err := gcmReader(valid).readPacket(); err != nil || !bytes.Equal(got, []byte{msgIgnore}) {
		t.Fatalf("valid fixture: %x, %v", got, err)
	}
	for i := 0; i < len(valid); i++ {
		if _, err := gcmReader(valid[:i]).readPacket(); err == nil {
			t.Fatalf("accepted truncation at %d", i)
		}
		bad := bytes.Clone(valid)
		bad[i] ^= 1
		if _, err := gcmReader(bad).readPacket(); err == nil {
			t.Fatalf("accepted corruption at %d", i)
		}
	}
	for _, pad := range []byte{0, 3, 15, 16, 255} {
		if _, err := gcmReader(gcmFixture(pad)).readPacket(); err == nil {
			t.Fatalf("accepted authenticated padding %d", pad)
		}
	}
	for _, n := range []uint32{0, 5, 17, maxPacket + 1, 0xffffffff} {
		bad := bytes.Clone(valid)
		binary.BigEndian.PutUint32(bad, n)
		if _, err := gcmReader(bad).readPacket(); err == nil {
			t.Fatalf("accepted length %d", n)
		}
	}
}

func TestGCMNonceCarry(t *testing.T) {
	d := direction{nonce: []byte{1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 255, 255}}
	d.advanceNonce()
	want := []byte{1, 2, 3, 4, 0, 0, 0, 0, 0, 1, 0, 0}
	if !bytes.Equal(d.nonce, want) {
		t.Fatalf("nonce = %x, want %x", d.nonce, want)
	}
	c := gcmReader(gcmFixture(14))
	if _, err := c.readPacket(); err != nil || c.in.nonce[11] != 1 || c.in.seq != 1 {
		t.Fatalf("successful packet did not advance state: %+v, %v", c.in, err)
	}
}

func FuzzReadGCM(f *testing.F) {
	f.Add(gcmFixture(14))
	f.Add(gcmFixture(255))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		payload, err := gcmReader(data).readPacket()
		if err == nil && len(payload) == 0 {
			t.Fatal("accepted empty payload")
		}
	})
}
