// Reads and writes SSH packets, in plain text before the key exchange and encrypted after it.

package sshprobe

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
)

// maxPacket is the biggest packet we accept. RFC 4253 says 35000 bytes is
// enough for everyone.
const maxPacket = 35000

// direction holds the state for one way of the connection.
type direction struct {
	blockSize int
	aead      cipher.AEAD
	nonce     []byte
	stream    cipher.Stream    // nil before the key exchange
	mac       func() hash.Hash // nil before the key exchange
	macKey    []byte
	seq       uint32 // counts every packet, encrypted or not
}

// macOf returns the MAC of a plain text packet with its sequence number.
func (d *direction) macOf(packet []byte) []byte {
	m := hmac.New(d.mac, d.macKey)
	_ = binary.Write(m, binary.BigEndian, d.seq)
	m.Write(packet)
	return m.Sum(nil)
}

func (c *conn) writePacket(payload []byte) error {
	d := &c.out
	pad := d.blockSize - (5+len(payload))%d.blockSize
	if d.aead != nil {
		pad = d.blockSize - (1+len(payload))%d.blockSize
	}
	if pad < 4 {
		pad += d.blockSize
	}
	packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	packet = append(packet, byte(pad))
	packet = append(packet, payload...)
	padding := make([]byte, pad)
	_, _ = rand.Read(padding)
	packet = append(packet, padding...)
	if d.aead != nil {
		packet = d.aead.Seal(packet[:4], d.nonce, packet[4:], packet[:4])
		d.advanceNonce()
		d.seq++
		_, err := c.nc.Write(packet)
		return err
	}

	var mac []byte
	if d.stream != nil {
		mac = d.macOf(packet)
		d.stream.XORKeyStream(packet, packet)
	}
	d.seq++
	_, err := c.nc.Write(append(packet, mac...))
	return err
}

func (c *conn) readPacket() ([]byte, error) {
	d := &c.in
	if d.aead != nil {
		return c.readGCM()
	}
	first := make([]byte, d.blockSize)
	if _, err := io.ReadFull(c.r, first); err != nil {
		return nil, err
	}
	if d.stream != nil {
		d.stream.XORKeyStream(first, first)
	}
	length := binary.BigEndian.Uint32(first)
	if length < 5 || length > maxPacket || (length+4)%uint32(d.blockSize) != 0 {
		return nil, fmt.Errorf("bad packet length %d", length)
	}
	packet := make([]byte, 4+length)
	copy(packet, first)
	if _, err := io.ReadFull(c.r, packet[len(first):]); err != nil {
		return nil, err
	}
	if d.stream != nil {
		d.stream.XORKeyStream(packet[len(first):], packet[len(first):])
		got := make([]byte, d.mac().Size())
		if _, err := io.ReadFull(c.r, got); err != nil {
			return nil, err
		}
		if !hmac.Equal(got, d.macOf(packet)) {
			return nil, errors.New("packet MAC doesn't match")
		}
	}
	d.seq++

	pad := int(packet[4])
	if pad < 4 || 5+pad >= len(packet) {
		return nil, fmt.Errorf("bad padding length %d", pad)
	}
	return packet[5 : len(packet)-pad], nil
}

// advanceNonce increments only the invocation counter, preserving the fixed salt.
func (d *direction) advanceNonce() {
	for i := len(d.nonce) - 1; i >= 4; i-- {
		d.nonce[i]++
		if d.nonce[i] != 0 {
			break
		}
	}
}

func (c *conn) readGCM() ([]byte, error) {
	d := &c.in
	header := make([]byte, 4)
	if _, err := io.ReadFull(c.r, header); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(header)
	if n < 16 || n > maxPacket || n%uint32(d.blockSize) != 0 {
		return nil, fmt.Errorf("bad packet length %d", n)
	}
	sealed := make([]byte, int(n)+d.aead.Overhead())
	if _, err := io.ReadFull(c.r, sealed); err != nil {
		return nil, err
	}
	plain, err := d.aead.Open(nil, d.nonce, sealed, header)
	if err != nil {
		return nil, err
	}
	d.advanceNonce()
	d.seq++
	pad := int(plain[0])
	if pad < 4 || 1+pad >= len(plain) {
		return nil, fmt.Errorf("bad padding length %d", pad)
	}
	return plain[1 : len(plain)-pad], nil
}
