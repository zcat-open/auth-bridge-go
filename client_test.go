package mvpauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func testClient(t *testing.T) *Client {
	seed := sha256.Sum256([]byte("PLT-627 public test seed only"))
	c, e := New(Config{Environment: "test", Seed: base64.StdEncoding.EncodeToString(seed[:]), PlanningAgentID: 1, ContentAgentID: 2})
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func TestProof(t *testing.T) {
	c := testClient(t)
	var f struct {
		Host    string
		Vectors []struct{ Method, Path, Body, Authorization, TS, Nonce, Proof string }
	}
	data, e := os.ReadFile("testdata/vectors.json")
	if e != nil || json.Unmarshal(data, &f) != nil || len(f.Vectors) != 5 {
		t.Fatal("fixture")
	}
	for _, v := range f.Vectors {
		r := httptest.NewRequest(v.Method, "https://"+f.Host+v.Path, nil)
		r.Header.Set("Authorization", v.Authorization)
		c.sign(r, []byte(v.Body), v.TS, v.Nonce)
		if r.Header.Get("X-Al-Proof") != v.Proof {
			t.Fatal(v.Path)
		}
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestRoutes(t *testing.T) {
	c := testClient(t)
	token := "mvp_v1_" + strings.Repeat("x", 43)
	reply := `{"success":true,"result":{"id":921,"bid":10,"role":"T","login_status":1}}`
	code := 200
	seen := map[string]bool{}
	c.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		nonce := r.Header.Get("X-Al-Nonce")
		if nonce == "" || seen[nonce] || r.Header.Get("X-Al-Proof") == "" || r.URL.Host != "api.aix101.com" {
			t.Fatal("signing")
		}
		seen[nonce] = true
		if r.URL.Path == generatePath {
			b, _ := io.ReadAll(r.Body)
			if string(b) != `{"agent_id":1,"text":"abc"}` {
				t.Fatal("agent")
			}
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(reply)), Header: http.Header{}}, nil
	})
	mux := http.NewServeMux()
	c.Register(mux)
	mux.Handle("/private", c.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := Current(r.Context())
		if !ok || u.ID != 921 {
			t.Fatal("identity")
		}
	})))
	call := func(path, body, auth, origin string, want int) {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") == "" {
			t.Fatalf("%s got %d want %d", path, w.Code, want)
		}
	}
	call("/private", "", "main", Origin, 401)
	call(RefreshPath, "", token, "https://other.invalid", 403)
	call(ExchangePath, "{}", token, Origin, 400)
	if len(seen) != 0 {
		t.Fatal("unexpected request")
	}
	call("/private", "", token, Origin, 200)
	reply = strings.Replace(reply, "10", "11", 1)
	call("/private", "", token, Origin, 403)
	reply = strings.ReplaceAll(strings.Replace(reply, "11", "10", 1), `"T"`, `"S"`)
	call("/private", "", token, Origin, 403)
	for _, code = range []int{401, 403, 503} {
		call("/private", "", token, Origin, code)
	}
	code = 200
	reply = `{"success":true,"result":{"text":"ok"}}`
	if s, e := c.Generate(context.Background(), token, "planning", "abc"); s != "ok" || e != nil {
		t.Fatal(e)
	}
	if _, e := c.Generate(context.Background(), token, "other", "abc"); e != ErrDenied {
		t.Fatal("purpose")
	}
	reply = `{"token":"mvp_v1_` + strings.Repeat("y", 43) + `"}`
	call(RefreshPath, "{}", token, Origin, 200)
	reply = `{"success":true,"result":true}`
	call(LogoutPath, "{}", token, Origin, 200)
}
