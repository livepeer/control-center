package secrets

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"strings"
	"testing"
)

func TestHPKEBrowserInteroperabilityAndBinding(t *testing.T) {
	for file, kem := range map[string]hpke.KEM{"testdata/hpke.json": ClassicalKEM(), "testdata/hpke-hybrid.json": HybridKEM()} {
		t.Run(KEMName(kem), func(t *testing.T) { testHPKEVector(t, file, kem) })
	}
}

// testHPKEVector opens a data key that hpke-js sealed, then checks that every
// part of the binding, the purpose, the origin and the ciphertext are bound.
func testHPKEVector(t *testing.T, file string, kem hpke.KEM) {
	raw, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		Private []byte  `json:"private_key"`
		Key     []byte  `json:"data_key"`
		Sealed  []byte  `json:"js_upload"`
		Public  []byte  `json:"public_key"`
		Go      []byte  `json:"go_delivery"`
		Origin  string  `json:"origin"`
		Binding Binding `json:"binding"`
	}
	if e = json.Unmarshal(raw, &v); e != nil {
		t.Fatal(e)
	}
	private, e := kem.NewPrivateKey(v.Private)
	if e != nil || !bytes.Equal(private.PublicKey().Bytes(), v.Public) {
		t.Fatal("vector key", e)
	}
	if KEMName(RecipientKEM(v.Public)) != KEMName(kem) || KEMName(SealedKEM(v.Sealed)) != KEMName(kem) {
		t.Fatal("key or envelope size does not identify the KEM")
	}
	if key, e := OpenDataKey(private, KeyInfo("delivery", v.Origin, v.Binding), v.Go); e != nil || !bytes.Equal(key, v.Key) {
		t.Fatal("Go delivery vector", e)
	}
	info := KeyInfo("upload", v.Origin, v.Binding)
	key, e := OpenDataKey(private, info, v.Sealed)
	if e != nil || !bytes.Equal(key, v.Key) {
		t.Fatal("hpke-js/Go incompatibility", e)
	}
	wrong, _ := kem.GenerateKey()
	if _, e = OpenDataKey(wrong, info, v.Sealed); e == nil {
		t.Fatal("wrong recipient accepted")
	}
	for _, mutate := range []func(*Binding){
		func(b *Binding) { b.Owner += "x" }, func(b *Binding) { b.ID += "x" },
		func(b *Binding) { b.Name += "x" }, func(b *Binding) { b.Key += "x" }, func(b *Binding) { b.Version += "x" },
	} {
		b := v.Binding
		mutate(&b)
		if _, e = OpenDataKey(private, KeyInfo("upload", v.Origin, b), v.Sealed); e == nil {
			t.Fatal("substituted binding accepted")
		}
	}
	for _, changed := range [][]byte{KeyInfo("delivery", v.Origin, v.Binding), KeyInfo("upload", "https://other.test", v.Binding)} {
		if _, e = OpenDataKey(private, changed, v.Sealed); e == nil {
			t.Fatal("wrong purpose/origin accepted")
		}
	}
	// The first byte, one in the KEM share, the last byte of enc (for the
	// hybrid KEM, inside its X25519 share), and the last byte of the tag.
	for _, at := range []int{0, 40, len(v.Sealed) - sealedDataKeySize - 1, len(v.Sealed) - 1} {
		v.Sealed[at] ^= 1
		if _, e = OpenDataKey(private, info, v.Sealed); e == nil {
			t.Fatal("modified envelope accepted", at)
		}
		v.Sealed[at] ^= 1
	}
}

// The sizes that select a KEM must match what each KEM really produces, and
// a key must never open an envelope of the other KEM.
func TestEnvelopeSizesSelectTheKEM(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	info := KeyInfo("upload", "https://secrets.test", Binding{})
	for _, kem := range []hpke.KEM{HybridKEM(), ClassicalKEM()} {
		private, _ := kem.GenerateKey()
		public := private.PublicKey().Bytes()
		if KEMName(RecipientKEM(public)) != KEMName(kem) {
			t.Fatal("public key size", KEMName(kem), len(public))
		}
		sealed, e := SealDataKey(public, info, key)
		if e != nil || KEMName(SealedKEM(sealed)) != KEMName(kem) {
			t.Fatal("sealed size", KEMName(kem), len(sealed), e)
		}
		other := HybridKEM()
		if kem.ID() == other.ID() {
			other = ClassicalKEM()
		}
		otherPrivate, _ := other.GenerateKey()
		if _, e = OpenDataKey(otherPrivate, info, sealed); e == nil {
			t.Fatal("envelope opened with the other KEM's key", KEMName(kem))
		}
		if _, e = OpenDataKey(private, info, append(sealed, 0)); e == nil {
			t.Fatal("oversized envelope accepted")
		}
		if _, e = SealDataKey(public, info, key[:31]); e == nil {
			t.Fatal("short data key sealed")
		}
	}
	mlkemOnly, _ := hpke.MLKEM768().GenerateKey()
	for _, public := range [][]byte{nil, make([]byte, 31), make([]byte, 33), mlkemOnly.PublicKey().Bytes()} {
		if _, e := SealDataKey(public, info, key); e == nil || KEMName(RecipientKEM(public)) != "unknown" {
			t.Fatal("unsupported recipient key accepted", len(public))
		}
	}
	if _, e := OpenDataKey(nil, info, make([]byte, 80)); e == nil {
		t.Fatal("nil key accepted")
	}
	for size, want := range map[int]string{31: "unknown", 32: "x25519", 33: "unknown", 1215: "unknown", 1216: "mlkem768-x25519", 1217: "unknown"} {
		if got := KEMName(RecipientKEM(make([]byte, size))); got != want {
			t.Fatal("recipient key size", size, got)
		}
	}
	for size, want := range map[int]string{79: "unknown", 80: "x25519", 81: "unknown", 1167: "unknown", 1168: "mlkem768-x25519", 1169: "unknown"} {
		if got := KEMName(SealedKEM(make([]byte, size))); got != want {
			t.Fatal("sealed key size", size, got)
		}
	}
}

func TestDataKeysCannotBeSerialized(t *testing.T) {
	raw, e := json.Marshal(Resolved{DataKey: Sensitive("usable-key-sentinel")})
	if e != nil || bytes.Contains(raw, []byte("data_key")) || bytes.Contains(raw, []byte("usable-key-sentinel")) {
		t.Fatal("local data key reached JSON", e)
	}
}

func TestServiceEncryptionPrivateKeyPEM(t *testing.T) {
	private, _ := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x42}, 32))
	der, _ := x509.MarshalPKCS8PrivateKey(private)
	parsed, e := ParseEncryptionPrivate(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if e != nil || !bytes.Equal(parsed.PublicKey().Bytes(), private.PublicKey().Bytes()) {
		t.Fatal("OpenSSL PKCS8 format rejected", e)
	}
	if _, e = ParseEncryptionPrivate([]byte("not a key")); e == nil {
		t.Fatal("invalid key accepted")
	}
}

func TestServiceHybridEncryptionKeySeed(t *testing.T) {
	seed := bytes.Repeat([]byte{0x42}, 32)
	want, _ := HybridKEM().NewPrivateKey(seed)
	encoded := base64.StdEncoding.EncodeToString(seed)
	for _, raw := range []string{encoded, encoded + "\n", " " + encoded + "\r\n"} {
		parsed, e := ParseHybridEncryptionPrivate([]byte(raw))
		if e != nil || !bytes.Equal(parsed.PublicKey().Bytes(), want.PublicKey().Bytes()) {
			t.Fatalf("seed %q rejected: %v", raw, e)
		}
	}
	x25519, _ := ecdh.X25519().NewPrivateKey(seed)
	der, _ := x509.MarshalPKCS8PrivateKey(x25519)
	// "QkI=" ends the seed; "QkJ=" sets padding bits and decodes to the same
	// bytes only under a lenient decoder.
	nonCanonical := strings.TrimSuffix(encoded, "I=") + "J="
	if len(nonCanonical) != len(encoded) {
		t.Fatal("unexpected seed encoding", encoded)
	}
	for _, raw := range []string{"", base64.StdEncoding.EncodeToString(seed[:31]), base64.StdEncoding.EncodeToString(append(seed, 0)),
		base64.RawStdEncoding.EncodeToString(seed), base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32)), nonCanonical,
		encoded[:20] + "\n" + encoded[20:], encoded[:20] + "\r\n" + encoded[20:], encoded + encoded,
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))} {
		if _, e := ParseHybridEncryptionPrivate([]byte(raw)); e == nil {
			t.Fatalf("invalid seed %q accepted", raw)
		}
	}
}
