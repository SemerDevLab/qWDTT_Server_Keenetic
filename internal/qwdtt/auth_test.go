package qwdtt

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/sha3"
)

func TestRouterLogin(t *testing.T) {
	for _, mode := range []string{"legacy", "ndw4", "badSignature", "open"} {
		t.Run(mode, func(t *testing.T) {
			b64 := base64.StdEncoding
			salt := make([]byte, 16)
			var first, finalProof string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if mode == "open" {
					return
				}
				if r.Method == "GET" {
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "test"})
					w.Header().Set("X-NDM-Realm", "router")
					w.Header().Set("X-NDM-Challenge", "challenge")
					w.Header().Add("WWW-Authenticate", "x-ndw2-interactive")
					if mode != "legacy" {
						w.Header().Add("WWW-Authenticate", "x-ndw4-interactive")
					}
					w.WriteHeader(401)
					return
				}
				if cookie, err := r.Cookie("sid"); err != nil || cookie.Value != "test" {
					t.Error("missing cookie")
				}
				var fields map[string]string
				json.NewDecoder(r.Body).Decode(&fields)
				if mode == "legacy" {
					if fields["password"] != "309c7b48927410e7e6a9d1b7ddefe7f5ee31df336ebc4dbb770e6a36efc23d5a" {
						t.Error("legacy hash")
					}
					return
				}
				var data any
				switch {
				case fields["signature-proof"] != "":
					if fields["signature-proof"] != finalProof {
						t.Error("invalid final proof")
					}
					if mode == "badSignature" {
						t.Error("accepted invalid signature")
					}
					return
				case fields["proof"] != "":
					key := argon2.IDKey([]byte("secret"), salt, 2, 8, 1, 64)
					msg := "login1=admin,nonce1=" + first + ";iter2=2,memcost2=8,nonce2=server,salt2=" + b64.EncodeToString(salt) + ";login3=admin,nonce3=server"
					clientKey := ndwMAC(key, "NDW4 Interactive Client Key")
					stored := sha3.Sum512(clientKey)
					expected := func(message string) string {
						p := ndwMAC(stored[:], message)
						for i := range p {
							p[i] ^= clientKey[i]
						}
						return b64.EncodeToString(p)
					}
					if fields["proof"] != expected(msg) {
						t.Error("invalid client proof")
					}
					sig := ndwMAC(ndwMAC(key, "NDW4 Interactive Server Key"), msg)
					finalProof = expected(msg + ";signature4=" + b64.EncodeToString(sig))
					if mode == "badSignature" {
						sig[0] ^= 1
					}
					data = map[string]string{"signature": b64.EncodeToString(sig)}
				default:
					first = fields["nonce"]
					data = map[string]any{"salt": b64.EncodeToString(salt), "nonce": "server", "iter": 2, "memcost": 8}
				}
				raw, _ := json.Marshal(data)
				w.Header().Set("X-NDM-Data", b64.EncodeToString(raw))
				w.WriteHeader(401)
			}))
			defer srv.Close()
			err := authenticateRouter(context.Background(), srv.URL+"/auth", "admin", "secret")
			if (err == nil) != (mode == "legacy" || mode == "ndw4") {
				t.Fatalf("unexpected result %v", err)
			}
		})
	}
}
