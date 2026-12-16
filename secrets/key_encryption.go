package secrets

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
)

// Data keys use RFC 9180 base mode with HKDF-SHA256 and AES-256-GCM, sealed
// to either KEM below. Wire encoding is enc || ciphertext, so the sizes of a
// public key and of a sealed key identify the KEM. HPKE binds the KEM ID into
// its key schedule, so both KEMs share one info string.
//
// HybridKEM is MLKEM768-X25519 (X-Wing, KEM ID 0x647a) from
// draft-ietf-hpke-pq: a sealed key stays confidential while either ML-KEM-768
// or X25519 holds.
func HybridKEM() hpke.KEM { return hpke.MLKEM768X25519() }

// ClassicalKEM is DHKEM(X25519, HKDF-SHA256). It remains accepted only until
// X25519-only envelopes are retired.
func ClassicalKEM() hpke.KEM { return hpke.DHKEM(ecdh.X25519()) }

const (
	classicalPublicSize = 32
	hybridPublicSize    = 1184 + 32 // ML-KEM-768 encapsulation key || X25519
	sealedDataKeySize   = 32 + 16   // AES-256-GCM over a 32-byte data key
	classicalSealedSize = 32 + sealedDataKeySize
	hybridSealedSize    = 1088 + 32 + sealedDataKeySize // ML-KEM-768 ciphertext || X25519 share
)

// KEMName labels a KEM for metrics; nil and other KEMs are "unknown".
func KEMName(k hpke.KEM) string {
	switch {
	case k == nil:
	case k.ID() == HybridKEM().ID():
		return "mlkem768-x25519"
	case k.ID() == ClassicalKEM().ID():
		return "x25519"
	}
	return "unknown"
}

// RecipientKEM returns the KEM a serialized public key belongs to, or nil.
func RecipientKEM(public []byte) hpke.KEM {
	switch len(public) {
	case hybridPublicSize:
		return HybridKEM()
	case classicalPublicSize:
		return ClassicalKEM()
	}
	return nil
}

// SealedKEM returns the KEM a sealed data key was sealed with, or nil.
func SealedKEM(sealed []byte) hpke.KEM {
	switch len(sealed) {
	case hybridSealedSize:
		return HybridKEM()
	case classicalSealedSize:
		return ClassicalKEM()
	}
	return nil
}

// NewRecipientKey parses a public key of either KEM.
func NewRecipientKey(public []byte) (hpke.PublicKey, error) {
	kem := RecipientKEM(public)
	if kem == nil {
		return nil, ErrInvalid
	}
	key, e := kem.NewPublicKey(public)
	if e != nil {
		return nil, ErrInvalid
	}
	return key, nil
}

func KeyInfo(direction, origin string, b Binding) []byte {
	info, _ := json.Marshal([]string{"lpcc-data-key-v1", direction, origin, b.Owner, b.ID, b.Name, b.Key, b.Version})
	return info
}

func SealDataKey(public, info, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, ErrInvalid
	}
	recipient, e := NewRecipientKey(public)
	if e != nil {
		return nil, e
	}
	sealed, e := hpke.Seal(recipient, hpke.HKDFSHA256(), hpke.AES256GCM(), info, key)
	if e != nil {
		return nil, ErrInvalid
	}
	return sealed, nil
}

// OpenDataKey opens a key sealed to private's KEM and refuses any other size.
// HPKE would also fail on another KEM's envelope; the size check keeps such
// input away from decapsulation.
func OpenDataKey(private hpke.PrivateKey, info, sealed []byte) (Sensitive, error) {
	if private == nil {
		return nil, ErrInvalid
	}
	if kem := SealedKEM(sealed); kem == nil || kem.ID() != private.KEM().ID() {
		return nil, ErrInvalid
	}
	key, e := hpke.Open(private, hpke.HKDFSHA256(), hpke.AES256GCM(), info, sealed)
	if e != nil || len(key) != 32 {
		clear(key)
		return nil, ErrInvalid
	}
	return key, nil
}

// ParseEncryptionPrivate reads the service's X25519 key as PKCS #8 PEM, as
// written by `openssl genpkey -algorithm X25519`.
func ParseEncryptionPrivate(raw []byte) (hpke.PrivateKey, error) {
	p, _ := pem.Decode(raw)
	if p == nil {
		return nil, ErrInvalid
	}
	value, e := x509.ParsePKCS8PrivateKey(p.Bytes)
	if e != nil {
		return nil, ErrInvalid
	}
	key, ok := value.(*ecdh.PrivateKey)
	if !ok || key.Curve() != ecdh.X25519() {
		return nil, ErrInvalid
	}
	return hpke.NewDHKEMPrivateKey(key)
}

// ParseHybridEncryptionPrivate reads the service's MLKEM768-X25519 key: the
// standard base64 encoding of its 32-byte seed on one line, as written by
// `openssl rand -base64 32`. X.509 has no encoding for this KEM yet.
func ParseHybridEncryptionPrivate(raw []byte) (hpke.PrivateKey, error) {
	text := bytes.TrimSpace(raw)
	// The decoder skips line breaks anywhere; allow only the trailing one.
	if bytes.ContainsAny(text, "\r\n") || base64.StdEncoding.DecodedLen(len(text)) > 33 {
		return nil, ErrInvalid
	}
	seed := make([]byte, base64.StdEncoding.DecodedLen(len(text)))
	defer clear(seed)
	n, e := base64.StdEncoding.Strict().Decode(seed, text)
	if e != nil || n != 32 {
		return nil, ErrInvalid
	}
	seed = seed[:n]
	key, e := HybridKEM().NewPrivateKey(seed)
	if e != nil {
		return nil, ErrInvalid
	}
	return key, nil
}
