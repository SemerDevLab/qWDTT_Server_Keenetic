package qwdtt

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/sha3"
)

func ndwMAC(key []byte, message string) []byte {
	m := hmac.New(sha3.New512, key)
	m.Write([]byte(message))
	return m.Sum(nil)
}

func loginNDW4(ctx context.Context, httpClient *http.Client, url, login, password string) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	b64 := base64.StdEncoding
	first := b64.EncodeToString(nonce[:])
	var params struct {
		Salt, Nonce   string
		Iter, Memcost uint32
	}
	if err := ndwStep(ctx, httpClient, url, map[string]string{"login": login, "nonce": first}, &params); err != nil {
		return err
	}
	salt, err := b64.DecodeString(params.Salt)
	if err != nil || len(salt) != 16 || params.Nonce == "" || params.Iter != 2 || params.Memcost != 8 {
		return errors.New("invalid NDW4 challenge")
	}
	key := argon2.IDKey([]byte(password), salt, params.Iter, params.Memcost, 1, 64)
	client := ndwMAC(key, "NDW4 Interactive Client Key")
	stored := sha3.Sum512(client)
	server := ndwMAC(key, "NDW4 Interactive Server Key")
	msg := fmt.Sprintf("login1=%s,nonce1=%s;iter2=%d,memcost2=%d,nonce2=%s,salt2=%s;login3=%s,nonce3=%s", login, first, params.Iter, params.Memcost, params.Nonce, params.Salt, login, params.Nonce)
	proof := func(message string) string {
		p := ndwMAC(stored[:], message)
		for i := range p {
			p[i] ^= client[i]
		}
		return b64.EncodeToString(p)
	}
	var reply struct{ Signature string }
	if err := ndwStep(ctx, httpClient, url, map[string]string{"login": login, "nonce": params.Nonce, "proof": proof(msg)}, &reply); err != nil {
		return err
	}
	signature, err := b64.DecodeString(reply.Signature)
	if err != nil || !hmac.Equal(signature, ndwMAC(server, msg)) {
		return errInvalidWebCredentials
	}
	return ndwStep(ctx, httpClient, url, map[string]string{"login": login, "nonce": params.Nonce, "signature-proof": proof(msg + ";signature4=" + reply.Signature)}, nil)
}

func ndwStep(ctx context.Context, httpClient *http.Client, url string, fields map[string]string, out any) error {
	body, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil && resp.StatusCode == http.StatusOK {
		return nil
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("unexpected NDW4 status %d", resp.StatusCode)
	}
	if out == nil || resp.Header.Get("X-NDM-Data") == "" {
		return errInvalidWebCredentials
	}
	data, err := base64.StdEncoding.DecodeString(resp.Header.Get("X-NDM-Data"))
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}
