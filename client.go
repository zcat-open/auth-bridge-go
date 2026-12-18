// Package mvpauth 为信奥联盟提供应用授权。所有凭证仅发往固定 EDU 服务。
package mvpauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	Origin       = "https://al-solution.zcat.cn"
	Bid          = 10
	ExchangePath = "/api/public/user/account/login_auto"
	RefreshPath  = "/api/alliance/refresh"
	LogoutPath   = "/api/alliance/logout"
	selfPath     = "/api/user/self"
	rotatePath   = "/api/user_refresh"
	revokePath   = "/api/user/alliance_logout"
	generatePath = "/v1/text/generate"
)

var (
	ErrInvalid      = errors.New("请求格式不正确")
	ErrUnauthorized = errors.New("应用授权失效，请重新授权")
	ErrDenied       = errors.New("没有此操作的权限")
	ErrUnavailable  = errors.New("授权或上游服务暂不可用")
)

type Config struct {
	Environment     string
	Seed            string `json:"-"`
	PlanningAgentID uint64
	ContentAgentID  uint64
}

type Client struct {
	env, origin       string
	key               ed25519.PrivateKey
	planning, content uint64
	client            *http.Client
}

// FromEnv 只读服务端变量。未配置生成能力时仍可使用登录与本人校验。
func FromEnv() (*Client, error) {
	var ids [2]uint64
	for i, k := range []string{"PLANNING_AGENT_ID", "CONTENT_AGENT_ID"} {
		if v := os.Getenv(k); v != "" {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil || n == 0 {
				return nil, ErrInvalid
			}
			ids[i] = n
		}
	}
	c, err := New(Config{Environment: os.Getenv("AL_AUTH_ENV"), Seed: os.Getenv("AL_SIGNING_SEED"), PlanningAgentID: ids[0], ContentAgentID: ids[1]})
	if err != nil {
		return nil, err
	}
	if u := strings.TrimSuffix(os.Getenv("PLATFORM_API_URL"), "/"); u != "" && u != c.origin {
		return nil, errors.New("PLATFORM_API_URL 与 AL_AUTH_ENV 不匹配")
	}
	return c, nil
}

func New(cfg Config) (*Client, error) {
	origin := map[string]string{"production": "https://api.zcat.cn", "preview": "https://pre.zcat.cn", "test": "https://api.aix101.com"}[cfg.Environment]
	if origin == "" {
		return nil, errors.New("AL_AUTH_ENV 必须为 test、preview 或 production")
	}
	seed, err := base64.StdEncoding.Strict().DecodeString(cfg.Seed)
	if err != nil || len(seed) != ed25519.SeedSize || base64.StdEncoding.EncodeToString(seed) != cfg.Seed {
		return nil, errors.New("AL_SIGNING_SEED 应为 32 字节种子的标准 Base64")
	}
	if (cfg.PlanningAgentID == 0) != (cfg.ContentAgentID == 0) || cfg.PlanningAgentID != 0 && cfg.PlanningAgentID == cfg.ContentAgentID {
		return nil, errors.New("规划与内容智能体需同时配置且不能相同")
	}
	return &Client{env: cfg.Environment, origin: origin, key: ed25519.NewKeyFromSeed(seed), planning: cfg.PlanningAgentID, content: cfg.ContentAgentID, client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func valid(s, prefix string) bool {
	if len(s) != len(prefix)+43 || !strings.HasPrefix(s, prefix) {
		return false
	}
	for _, ch := range s[len(prefix):] {
		if !(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-') {
			return false
		}
	}
	return true
}

// 签名与 HTTP 请求共用已编码的字节，不二次序列化；最后一行无换行符。
func (c *Client) sign(r *http.Request, body []byte, ts, nonce string) {
	msg := strings.Join([]string{"al-solution", c.env, r.URL.Host, r.Method, r.URL.Path, digest(body), digest([]byte(r.Header.Get("Authorization"))), ts, nonce}, "\n")
	r.Header.Set("X-Al-Time", ts)
	r.Header.Set("X-Al-Nonce", nonce)
	r.Header.Set("X-Al-Proof", base64.StdEncoding.EncodeToString(ed25519.Sign(c.key, []byte(msg))))
}

func (c *Client) call(ctx context.Context, path, token string, payload, out any) error {
	method := http.MethodPost
	timeout := 15 * time.Second
	switch path {
	case ExchangePath:
		if token != "" {
			return ErrInvalid
		}
	case selfPath:
		method = http.MethodGet
	case rotatePath, revokePath:
	case generatePath:
		timeout = 20 * time.Minute
	default:
		return ErrDenied
	}
	if path != ExchangePath && !valid(token, "mvp_v1_") {
		return ErrUnauthorized
	}
	var body []byte
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil || len(b) > 1<<20 {
			return ErrInvalid
		}
		body = b
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, method, c.origin+path, bytes.NewReader(body))
	if err != nil {
		return ErrInvalid
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Mvp", "al_solution")
	r.Header.Set("X-Client", "al_solution")
	r.Header.Set("X-Bid", "10")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	var nonce [24]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return ErrUnavailable
	}
	c.sign(r, body, strconv.FormatInt(time.Now().Unix(), 10), base64.RawURLEncoding.EncodeToString(nonce[:]))
	res, err := c.client.Do(r)
	if err != nil {
		return ErrUnavailable
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 200:
	case 400:
		return ErrInvalid
	case 401:
		return ErrUnauthorized
	case 403:
		return ErrDenied
	default:
		return ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	if err != nil || len(raw) > 2<<20 {
		return ErrUnavailable
	}
	// EDU 续期是唯一一个顶层返回 token 的接口。
	if path != rotatePath {
		var env struct {
			Success bool
			Result  json.RawMessage
		}
		if json.Unmarshal(raw, &env) != nil || !env.Success {
			return ErrUnavailable
		}
		raw = env.Result
	}
	if json.Unmarshal(raw, out) != nil {
		return ErrUnavailable
	}
	return nil
}

type Session struct {
	Token   string `json:"token"`
	Bid     int    `json:"bid"`
	Expires string `json:"tokenExpire,omitempty"`
	Sub     string `json:"sub,omitempty"`
}

func (c *Client) Exchange(ctx context.Context, ticket, verifier string) (Session, error) {
	if !valid(ticket, "alt1_") || !valid(verifier, "") {
		return Session{}, ErrInvalid
	}
	var s Session
	err := c.call(ctx, ExchangePath, "", map[string]string{"ticket": ticket, "verifier": verifier}, &s)
	if err != nil {
		return Session{}, err
	}
	if !valid(s.Token, "mvp_v1_") || s.Bid != Bid || s.Sub != "" {
		return Session{}, ErrDenied
	}
	return s, nil
}

func (c *Client) Refresh(ctx context.Context, token string) (Session, error) {
	var next struct {
		Token string `json:"token"`
	}
	if err := c.call(ctx, rotatePath, token, struct{}{}, &next); err != nil {
		return Session{}, err
	}
	if !valid(next.Token, "mvp_v1_") || next.Token == token {
		return Session{}, ErrUnavailable
	}
	return Session{Token: next.Token, Bid: Bid}, nil
}

func (c *Client) Logout(ctx context.Context, token string) error {
	var ok bool
	if err := c.call(ctx, revokePath, token, struct{}{}, &ok); err != nil {
		return err
	}
	if !ok {
		return ErrUnavailable
	}
	return nil
}

type User struct {
	ID          uint64 `json:"id"`
	Bid         int    `json:"bid"`
	Role        string `json:"role"`
	Name        string `json:"name"`
	Nickname    string `json:"nickname"`
	LoginStatus int    `json:"login_status"`
}

func (c *Client) Self(ctx context.Context, token string) (User, error) {
	var u User
	if err := c.call(ctx, selfPath, token, nil, &u); err != nil {
		return User{}, err
	}
	if u.ID == 0 || u.Bid != Bid || u.LoginStatus != 1 || (u.Role != "T" && u.Role != "A" && u.Role != "alliance_operator") {
		return User{}, ErrDenied
	}
	return u, nil
}

// Generate 只接受固定业务用途，不接受用户传入的模型或智能体 ID。调用方负责资料归属。
func (c *Client) Generate(ctx context.Context, token, purpose, text string) (string, error) {
	id := map[string]uint64{"planning": c.planning, "content": c.content}[purpose]
	if id == 0 {
		return "", ErrDenied
	}
	if strings.TrimSpace(text) == "" {
		return "", ErrInvalid
	}
	var result struct {
		Text *string `json:"text"`
	}
	if err := c.call(ctx, generatePath, token, map[string]any{"agent_id": id, "text": text}, &result); err != nil {
		return "", err
	}
	if result.Text == nil {
		return "", ErrUnavailable
	}
	return *result.Text, nil
}
