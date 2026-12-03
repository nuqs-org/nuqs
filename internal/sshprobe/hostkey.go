// Checks the server's host key signature, so a logged in scan knows it's
// talking to the server that owns the key before it sends a password.

package sshprobe

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // only to check old "ssh-rsa" signatures, which servers still send
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"math/big"
)

// HostKey is the server's public key, as the key exchange sent it.
type HostKey struct {
	Type string // like "ssh-ed25519"
	Blob []byte // the key in SSH's wire format, what known_hosts stores
}

// Fingerprint is the key's SHA256 fingerprint, written like OpenSSH does:
// "SHA256:" and unpadded base64.
func (k HostKey) Fingerprint() string {
	sum := sha256.Sum256(k.Blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// verifyHostKey checks that the server signed the exchange hash with the
// host key it sent. That proves it has the private key.
func verifyHostKey(keyBlob, sigBlob, exchangeHash []byte) (HostKey, error) {
	kr := reader{b: keyBlob}
	keyType := kr.string()
	sr := reader{b: sigBlob}
	sigType, sig := sr.string(), sr.blob()
	if kr.err != nil || sr.err != nil {
		return HostKey{}, errors.New("bad host key or signature")
	}
	key := HostKey{Type: keyType, Blob: keyBlob}
	bad := fmt.Errorf("the server's %s host key signature doesn't check out", keyType)

	switch keyType {
	case "ssh-ed25519":
		pub := kr.blob()
		if kr.err != nil || len(pub) != ed25519.PublicKeySize || sigType != keyType {
			return key, bad
		}
		if !ed25519.Verify(pub, exchangeHash, sig) {
			return key, bad
		}
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		curve, h := ecdsaCurve(keyType)
		kr.string() // the curve name again
		point := kr.blob()
		if kr.err != nil || sigType != keyType {
			return key, bad
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return key, bad
		}
		rs := reader{b: sig}
		r, s := new(big.Int).SetBytes(rs.blob()), new(big.Int).SetBytes(rs.blob())
		if rs.err != nil {
			return key, bad
		}
		h.Write(exchangeHash)
		if !ecdsa.Verify(pub, h.Sum(nil), r, s) {
			return key, bad
		}
	case "ssh-rsa":
		e, n := new(big.Int).SetBytes(kr.blob()), new(big.Int).SetBytes(kr.blob())
		if kr.err != nil || !e.IsInt64() || n.BitLen() < 2048 {
			return key, fmt.Errorf("the server's RSA host key is too weak to trust with a password")
		}
		pub := &rsa.PublicKey{N: n, E: int(e.Int64())}
		var hashed []byte
		var alg crypto.Hash
		switch sigType {
		case "rsa-sha2-512":
			sum := sha512.Sum512(exchangeHash)
			hashed, alg = sum[:], crypto.SHA512
		case "rsa-sha2-256":
			sum := sha256.Sum256(exchangeHash)
			hashed, alg = sum[:], crypto.SHA256
		case "ssh-rsa":
			sum := sha1.Sum(exchangeHash) //nolint:gosec // see the import
			hashed, alg = sum[:], crypto.SHA1
		default:
			return key, bad
		}
		if rsa.VerifyPKCS1v15(pub, alg, hashed, sig) != nil {
			return key, bad
		}
	default:
		return key, fmt.Errorf("the server only has a %s host key, which we can't check, so we won't send it a password", keyType)
	}
	return key, nil
}

// ecdsaCurve returns the curve and hash for an ECDSA host key type.
func ecdsaCurve(keyType string) (elliptic.Curve, hash.Hash) {
	switch keyType {
	case "ecdsa-sha2-nistp384":
		return elliptic.P384(), sha512.New384()
	case "ecdsa-sha2-nistp521":
		return elliptic.P521(), sha512.New()
	default:
		return elliptic.P256(), sha256.New()
	}
}
