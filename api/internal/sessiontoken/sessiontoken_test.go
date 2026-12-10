package sessiontoken

import (
	"encoding/base64"
	"testing"
)

func signed(payload string) string {
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." + encode([]byte(payload)) + ".signature"
}

func TestForOutsideApp(t *testing.T) {
	padded := base64.URLEncoding.EncodeToString([]byte(`{"sub":"u","client_id":"grafana"}`))
	for _, c := range []struct {
		name, token string
		outside     bool
	}{
		{"no token", "", false},
		{"opaque token", "session-a", false},
		{"the console's own session", signed(`{"sub":"u","role":"authenticated","session_id":"s"}`), false},
		{"issued to another app", signed(`{"sub":"u","role":"authenticated","client_id":"3f2c"}`), true},
		{"client given as a number", signed(`{"sub":"u","client_id":7}`), true},
		{"client given as an object", signed(`{"sub":"u","client_id":{"id":"x"}}`), true},
		{"empty client", signed(`{"sub":"u","client_id":""}`), false},
		{"null client", signed(`{"sub":"u","client_id":null}`), false},
		{"another spelling is another claim", signed(`{"sub":"u","Client_ID":"x"}`), false},
		{"padded payload", "header." + padded + ".signature", true},
		{"unreadable payload", "header.%%%.signature", true},
		{"payload that is not an object", signed(`["client_id"]`), true},
		{"two parts", "header.payload", false},
		{"four parts", "a.b.c.d", false},
	} {
		if got := ForOutsideApp(c.token); got != c.outside {
			t.Errorf("%s: got %v, want %v", c.name, got, c.outside)
		}
	}
}
