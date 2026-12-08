// Package sessiontoken inspects the sign-in tokens that browsers send to the
// console's services.
package sessiontoken

import (
	"encoding/base64"
	"encoding/json"
	"strings"
)

// ForOutsideApp reports whether Auth issued the token to another app that
// signs people in with the console's login. Auth marks such a token with the
// app's client ID. It is still the person's full session, so a service that
// acts for the person must refuse it, whatever Auth answers about it.
//
// The signature is not checked here. The caller asks Auth about the token
// next, and a token whose claims were altered fails there.
func ForOutsideApp(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false // Not a signed token: Auth decides.
	}
	claims := map[string]json.RawMessage{}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil || json.Unmarshal(payload, &claims) != nil {
		return true // A signed token that cannot be read is not one of ours.
	}
	client := strings.TrimSpace(string(claims["client_id"]))
	return client != "" && client != "null" && client != `""`
}
