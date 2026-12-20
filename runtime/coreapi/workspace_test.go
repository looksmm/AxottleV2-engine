package coreapi

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

func TestTelegramSignatureAndBinding(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ks := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}
	token := func(iss, nonce, client string, exp time.Time) string {
		pack := base64.RawURLEncoding.EncodeToString
		claims, _ := json.Marshal(map[string]any{"iss": iss, "aud": client, "nonce": nonce, "sub": "42", "iat": time.Now().Unix(), "exp": exp.Unix()})
		body := pack([]byte(`{"alg":"RS256"}`)) + "." + pack(claims)
		hash := sha256.Sum256([]byte(body))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
		if err != nil {
			t.Fatal(err)
		}
		return body + "." + pack(sig)
	}
	exp := time.Now().Add(time.Minute)
	good := token(telegramIssuer, "n", "12345", exp)
	if sub, err := verifyTelegram(t.Context(), ks, good, "12345", "n"); err != nil || sub != "42" {
		t.Fatal("valid token rejected", err)
	}
	for _, bad := range []string{token("https://invalid.example", "n", "12345", exp), token(telegramIssuer, "n", "12346", exp), token(telegramIssuer, "x", "12345", exp), token(telegramIssuer, "n", "12345", exp.Add(-2*time.Minute)), good + "evil"} {
		if _, err := verifyTelegram(t.Context(), ks, bad, "12345", "n"); err == nil {
			t.Fatal("invalid OIDC proof accepted")
		}
	}
	ws := newWorkspace(Config{PublicURL: "https://admin.example/"})
	id := ws.remember(telegramChallenge{Browser: "client"}, time.Minute)
	if _, ok := ws.consume(id, "other"); ok {
		t.Fatal("cross-browser callback")
	}
	if _, ok := ws.consume(id, "client"); !ok {
		t.Fatal("challenge not found")
	}
	if _, ok := ws.consume(id, "client"); ok {
		t.Fatal("callback replay")
	}
	if _, ok := ws.consume(ws.remember(telegramChallenge{}, -time.Second), ""); ok {
		t.Fatal("expired challenge")
	}
}
