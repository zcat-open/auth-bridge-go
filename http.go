package mvpauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
)

// Register 仅注册三个同源 POST 端点。也可将 SessionHandler 挂到现有路由器。
func (c *Client) Register(mux *http.ServeMux) {
	for _, p := range []string{ExchangePath, RefreshPath, LogoutPath} {
		mux.Handle(p, c.SessionHandler())
	}
}

func write(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	code := 200
	resp := map[string]any{"success": true, "status": "ok", "result": v}
	if err != nil {
		code = 503
		switch {
		case errors.Is(err, ErrUnauthorized):
			code = 401
		case errors.Is(err, ErrDenied):
			code = 403
		case errors.Is(err, ErrInvalid):
			code = 400
		default:
			err = ErrUnavailable
		}
		resp = map[string]any{"success": false, "errorCode": code, "errorMessage": err.Error()}
	}
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(resp)
}

// 防止在应用令牌上叠加主站身份。入站签名头、额外凭证和跨站请求不能转发。
func check(r *http.Request) error {
	for _, h := range []string{"Origin", "X-Bid", "X-Sub", "Authorization", "Sec-Fetch-Site"} {
		if len(r.Header.Values(h)) > 1 {
			return ErrDenied
		}
	}
	if o := r.Header.Get("Origin"); o != "" && o != Origin {
		return ErrDenied
	}
	if v := r.Header.Get("Sec-Fetch-Site"); v != "" && v != "same-origin" {
		return ErrDenied
	}
	if v := r.Header.Get("X-Bid"); v != "" && v != "10" {
		return ErrDenied
	}
	for _, h := range []string{"X-Sub", "X-Api-Key", "X-Al-Proof", "X-Al-Time", "X-Al-Nonce"} {
		if r.Header.Get(h) != "" {
			return ErrDenied
		}
	}
	if _, err := r.Cookie("token"); err == nil {
		return ErrDenied
	}
	return nil
}

func bearer(r *http.Request) (string, error) {
	v := r.Header.Get("Authorization")
	if !valid(v, "Bearer mvp_v1_") {
		return "", ErrUnauthorized
	}
	return strings.TrimPrefix(v, "Bearer "), nil
}

func (c *Client) SessionHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.EscapedPath() != r.URL.Path || r.Header.Get("Origin") != Origin {
			write(w, nil, ErrDenied)
			return
		}
		if err := check(r); err != nil {
			write(w, nil, err)
			return
		}
		if r.URL.Path == ExchangePath {
			media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if media != "application/json" || len(r.Header.Values("Authorization")) != 0 {
				write(w, nil, ErrInvalid)
				return
			}
			var b struct {
				Ticket   string `json:"ticket"`
				Verifier string `json:"verifier"`
			}
			d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
			d.DisallowUnknownFields()
			if d.Decode(&b) != nil || d.Decode(new(any)) != io.EOF {
				write(w, nil, ErrInvalid)
				return
			}
			session, err := c.Exchange(r.Context(), b.Ticket, b.Verifier)
			write(w, session, err)
			return
		}
		token, err := bearer(r)
		if err != nil {
			write(w, nil, err)
			return
		}
		switch r.URL.Path {
		case RefreshPath:
			session, err := c.Refresh(r.Context(), token)
			write(w, session, err)
		case LogoutPath:
			err := c.Logout(r.Context(), token)
			write(w, true, err)
		default:
			write(w, nil, ErrDenied)
		}
	})
}

// Authenticate 供已有 Gin 等路由在业务处理前使用。只信任本次平台本人校验。
func (c *Client) Authenticate(r *http.Request) (User, error) {
	if err := check(r); err != nil {
		return User{}, err
	}
	t, err := bearer(r)
	if err != nil {
		return User{}, err
	}
	return c.Self(r.Context(), t)
}

type userKey struct{}

func Current(ctx context.Context) (User, bool) { u, ok := ctx.Value(userKey{}).(User); return u, ok }
func (c *Client) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := c.Authenticate(r)
		if err != nil {
			write(w, nil, err)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, u)))
	})
}
