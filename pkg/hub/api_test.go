package hub_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"
)

type client struct {
	t    *testing.T
	base string
	hc   *http.Client
	csrf string
}

func (r *rig) client() *client {
	jar, _ := cookiejar.New(nil)
	// srv.Client() is one shared client: copy it so each test client has its
	// own cookies (and parallel callers do not race on the jar).
	hc := *r.srv.Client()
	hc.Jar = jar
	return &client{t: r.t, base: r.srv.URL, hc: &hc}
}

func (c *client) do(method, path string, body any, hdr map[string]string) (int, map[string]any) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" {
		req.Header.Set("X-MG-CSRF", c.csrf)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (c *client) login(pw string) int {
	code, out := c.do("POST", "/api/login", map[string]string{"username": "admin", "password": pw}, nil)
	if s, ok := out["csrf"].(string); ok {
		c.csrf = s
	}
	return code
}

func TestAPIRequiresLogin(t *testing.T) {
	r := newRig(t)
	_ = r.hub.SetPassword("correct horse battery")
	c := r.client()
	if code, _ := c.do("GET", "/api/state", nil, nil); code != 401 {
		t.Fatalf("state without login: %d", code)
	}
	if code := c.login("wrong password!"); code != 401 {
		t.Fatalf("wrong password: %d", code)
	}
	if code := c.login("correct horse battery"); code != 200 {
		t.Fatalf("login: %d", code)
	}
	code, st := c.do("GET", "/api/state", nil, nil)
	if code != 200 || st["methods"] == nil {
		t.Fatalf("state: %d %v", code, st)
	}
	for _, m := range st["methods"].([]any) {
		if strings.Contains(m.(map[string]any)["name"].(string), "legacy") {
			t.Fatal("legacy method offered")
		}
	}
}

func TestShortPasswordRejected(t *testing.T) {
	r := newRig(t)
	if err := r.hub.SetPassword("short"); err == nil {
		t.Fatal("accepted a 5-character password")
	}
}

func TestWritesNeedCSRFAndSameOrigin(t *testing.T) {
	r := newRig(t)
	_ = r.hub.SetPassword("correct horse battery")
	c := r.client()
	c.login("correct horse battery")
	good := c.csrf
	c.csrf = ""
	if code, _ := c.do("POST", "/api/join", nil, nil); code != 403 {
		t.Fatalf("write without CSRF: %d", code)
	}
	c.csrf = good
	if code, _ := c.do("POST", "/api/join", nil, map[string]string{"Origin": "https://evil.example"}); code != 403 {
		t.Fatalf("cross-origin write: %d", code)
	}
	code, out := c.do("POST", "/api/join", nil, nil)
	if code != 200 || !strings.HasPrefix(out["command"].(string), "meshgate node join 'mgjoin1.") {
		t.Fatalf("join: %d %v", code, out)
	}
}

func TestLoginRateLimited(t *testing.T) {
	r := newRig(t)
	_ = r.hub.SetPassword("correct horse battery")
	c := r.client()
	for i := 0; i < 5; i++ {
		c.login("nope nope nope")
	}
	if code := c.login("correct horse battery"); code != 429 {
		t.Fatalf("6th attempt: %d, want 429 even with the right password", code)
	}
}

func TestCreatePairViaAPIDeploysInBackground(t *testing.T) {
	r := newRig(t)
	_ = r.hub.SetPassword("correct horse battery")
	a := r.join("a", "10.0.0.1", newExec("iran"))
	b := r.join("b", "10.0.0.2", newExec("kharej"))
	c := r.client()
	c.login("correct horse battery")
	code, p := c.do("POST", "/api/pairs", map[string]any{"name": "web", "iran": a, "kharej": b, "method": "gre", "ports": []string{"443"}}, nil)
	if code != 202 {
		t.Fatalf("create: %d %v", code, p)
	}
	id := p["id"].(string)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if got, _ := r.hub.Pair(id); got.State == "healthy" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	got, _ := r.hub.Pair(id)
	t.Fatalf("pair never became healthy: %+v", got)
}

func TestUnknownJSONFieldsRejected(t *testing.T) {
	r := newRig(t)
	_ = r.hub.SetPassword("correct horse battery")
	c := r.client()
	c.login("correct horse battery")
	if code, _ := c.do("POST", "/api/pairs", map[string]any{"name": "x", "evil": true}, nil); code != 400 {
		t.Fatalf("got %d", code)
	}
}

func TestNodeEndpointRefusesBrowsers(t *testing.T) {
	r := newRig(t)
	req, _ := http.NewRequest("GET", r.srv.URL+"/v1/node", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Origin", "https://evil.example")
	resp, err := r.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols {
		t.Fatal("websocket upgrade accepted from a browser origin")
	}
}
