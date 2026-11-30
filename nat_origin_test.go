package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const natTestToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestWSOriginAuthentication(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values(originAuthHeader)) != 0 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(backend.Close)
	st := natTestState(t, backend.URL)
	setNATTestEnvironment(t, "192.0.2.1")
	nat, err := loadNATOrigin()
	if err != nil || nat == nil {
		t.Fatalf("loadNATOrigin: %v", err)
	}

	for _, tc := range []struct {
		name, peer, host string
		tls              bool
		nat              *natOrigin
		auth             []string
		want             int
	}{
		{"default Cloudflare", "173.245.48.1:1010", st.WS.Host, false, nil, nil, 204},
		{"default mapped Cloudflare", "[::ffff:173.245.48.1]:1010", st.WS.Host, false, nil, nil, 204},
		{"default strips header", "173.245.48.1:1010", st.WS.Host, false, nil, []string{natTestToken, "extra"}, 204},
		{"default denies NAT", "192.0.2.1:1010", st.WS.Host, true, nil, []string{natTestToken}, 404},
		{"NAT gateway TLS", "192.0.2.1:1010", st.WS.Host, true, nat, []string{natTestToken}, 204},
		{"mapped NAT gateway", "[::ffff:192.0.2.1]:1010", "WS.example.org:8443", true, nat, []string{natTestToken}, 204},
		{"cleartext", "192.0.2.1:1010", st.WS.Host, false, nat, []string{natTestToken}, 404},
		{"missing", "192.0.2.1:1010", st.WS.Host, true, nat, nil, 404},
		{"empty", "192.0.2.1:1010", st.WS.Host, true, nat, []string{""}, 404},
		{"wrong", "192.0.2.1:1010", st.WS.Host, true, nat, []string{strings.Repeat("f", 64)}, 404},
		{"duplicate", "192.0.2.1:1010", st.WS.Host, true, nat, []string{natTestToken, natTestToken}, 404},
		{"comma-separated", "192.0.2.1:1010", st.WS.Host, true, nat, []string{natTestToken + ", " + natTestToken}, 404},
		{"malformed", "192.0.2.1:1010", st.WS.Host, true, nat, []string{strings.ToUpper(natTestToken)}, 404},
		{"wrong gateway and spoofed forwarding headers", "192.0.2.99:1010", st.WS.Host, true, nat, []string{natTestToken}, 404},
		{"invalid peer", "invalid", st.WS.Host, true, nat, []string{natTestToken}, 404},
		{"wrong host", "192.0.2.1:1010", "other.example.org", true, nat, []string{natTestToken}, 404},
		{"invalid host port", "192.0.2.1:1010", st.WS.Host + ":x", true, nat, []string{natTestToken}, 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, st.WS.Path, nil)
			r.RemoteAddr, r.Host = tc.peer, tc.host
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			r.Header.Set("CF-Connecting-IP", "173.245.48.1")
			r.Header.Set("X-Forwarded-For", "192.0.2.1, 173.245.48.1")
			for _, value := range tc.auth {
				r.Header.Add(originAuthHeader, value)
			}
			w := httptest.NewRecorder()
			siteHandler(st, true, tc.nat).ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Errorf("status = %d, want %d", w.Code, tc.want)
			}
			if strings.Contains(w.Body.String(), natTestToken) {
				t.Error("credential present in response")
			}
		})
	}

	st.Token = "test-subscription"
	for _, ws := range []bool{false, true} {
		r := httptest.NewRequest(http.MethodGet, "/test-subscription/sub", nil)
		r.RemoteAddr, r.Host = "192.0.2.1:1010", st.WS.Host
		r.TLS = &tls.ConnectionState{}
		r.Header.Set(originAuthHeader, natTestToken)
		w := httptest.NewRecorder()
		siteHandler(st, ws, nat).ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("subscription route changed (WS listener = %t)", ws)
		}
	}
}

func TestNATOriginConfiguration(t *testing.T) {
	for _, name := range []string{"DUN_NAT_GATEWAY", "DUN_ORIGIN_TOKEN", "DUN_ORIGIN_TLS_CERT", "DUN_ORIGIN_TLS_KEY"} {
		t.Setenv(name, "")
	}
	if nat, err := loadNATOrigin(); nat != nil || err != nil {
		t.Fatalf("empty configuration: %v", err)
	}
	setNATTestEnvironment(t, "::ffff:192.0.2.1")
	if nat, err := loadNATOrigin(); err != nil || nat == nil || nat.gateway.String() != "192.0.2.1" {
		t.Fatalf("mapped gateway configuration: %v", err)
	}
	for _, tc := range []struct{ name, value string }{
		{"DUN_NAT_GATEWAY", ""},
		{"DUN_NAT_GATEWAY", "192.0.2.0/24"},
		{"DUN_NAT_GATEWAY", "::ffff:0.0.0.0"},
		{"DUN_ORIGIN_TOKEN", ""},
		{"DUN_ORIGIN_TOKEN", "bad-test-token"},
		{"DUN_ORIGIN_TOKEN", strings.Repeat("g", 64)},
		{"DUN_ORIGIN_TOKEN", strings.ToUpper(natTestToken)},
		{"DUN_ORIGIN_TLS_CERT", filepath.Join(t.TempDir(), "missing.pem")},
		{"DUN_ORIGIN_TLS_CERT", "relative-cert.pem"},
		{"DUN_ORIGIN_TLS_KEY", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.name, tc.value)
			nat, err := loadNATOrigin()
			if nat != nil || err == nil || strings.Contains(err.Error(), natTestToken) {
				t.Error("invalid configuration must leave NAT disabled and return a sanitized error")
			}
		})
	}
}

func TestNATOriginWebSocketUpgrade(t *testing.T) {
	const accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" || len(r.Header.Values(originAuthHeader)) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("backend hijack failed")
			return
		}
		defer conn.Close()
		fmt.Fprintf(buf, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		buf.Flush()
	}))
	t.Cleanup(backend.Close)
	st := natTestState(t, backend.URL)
	setNATTestEnvironment(t, "127.0.0.1")
	nat, err := loadNATOrigin()
	if err != nil || nat == nil {
		t.Fatalf("loadNATOrigin: %v", err)
	}
	server := httptest.NewUnstartedServer(nil)
	server.Config = wsOriginServer(st, nat)
	server.TLS = server.Config.TLSConfig
	server.StartTLS()
	t.Cleanup(server.Close)

	r, err := http.NewRequest(http.MethodGet, server.URL+st.WS.Path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = st.WS.Host
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set(originAuthHeader, natTestToken)
	client := server.Client()
	client.Timeout = 5 * time.Second
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != accept {
		t.Errorf("unexpected WebSocket response: %s", resp.Status)
	}
	resp.Body.Close()

	rejected := r.Clone(r.Context())
	rejected.Header.Del(originAuthHeader)
	if resp, err := client.Do(rejected); err == nil {
		resp.Body.Close()
		t.Errorf("unauthenticated Upgrade returned %s instead of closing the connection", resp.Status)
	}
}

func natTestState(t *testing.T, backendURL string) *State {
	t.Helper()
	backend, err := url.Parse(backendURL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(backend.Port())
	if err != nil {
		t.Fatal(err)
	}
	return &State{WS: &WS{Host: "ws.example.org", Path: "/ws-test", Inner: port}}
}

func setNATTestEnvironment(t *testing.T, gateway string) {
	t.Helper()
	server := httptest.NewTLSServer(nil)
	cert := server.TLS.Certificates[0]
	server.Close()
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DUN_NAT_GATEWAY", gateway)
	t.Setenv("DUN_ORIGIN_TOKEN", natTestToken)
	t.Setenv("DUN_ORIGIN_TLS_CERT", certFile)
	t.Setenv("DUN_ORIGIN_TLS_KEY", keyFile)
}
