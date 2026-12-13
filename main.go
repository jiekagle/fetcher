package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const upstreamAPI = "https://proxy.scdn.io/api/get_proxy.php"

// 上游单次最多返回 20 条，超过就分多次并行拉取再去重合并
const upstreamBatch = 20
const maxCalls = 10 // 最多 10 次 x 20 条 = 200 条
const maxCount = 200

var validProtocols = map[string]bool{
	"all":    true,
	"http":   true,
	"https":  true,
	"socks4": true,
	"socks5": true,
}

var allProtocols = []string{"http", "https", "socks4", "socks5"}

var countryRe = regexp.MustCompile(`^[A-Za-z]{2}$`)

var countryNames = map[string]string{
	"HK": "香港", "SG": "新加坡", "JP": "日本", "KR": "韩国",
	"US": "美国", "GB": "英国", "DE": "德国", "FR": "法国",
	"NL": "荷兰", "CA": "加拿大", "AU": "澳大利亚", "BR": "巴西",
	"IN": "印度", "TR": "土耳其", "ID": "印尼", "TH": "泰国",
	"VN": "越南", "MY": "马来西亚", "PH": "菲律宾",
}

// ---- config ----

type config struct {
	port string
	user string
	pass string
}

func loadConfig() config {
	cfg := config{
		port: os.Getenv("PORT"),
		user: os.Getenv("APP_USER"),
		pass: os.Getenv("APP_PASS"),
	}
	if cfg.port == "" {
		cfg.port = "8080"
	}
	if cfg.user == "" {
		cfg.user = "admin"
	}
	if cfg.pass == "" {
		cfg.pass = "admin123"
		log.Println("WARNING: APP_PASS not set, using default password 'admin123'. Set APP_USER/APP_PASS in Hostless env vars.")
	}
	return cfg
}

// ---- sessions (in-memory, single instance) ----

type sessionStore struct {
	mu       sync.Mutex
	sessions map[string]time.Time
}

func newSessionStore() *sessionStore {
	return &sessionStore{sessions: make(map[string]time.Time)}
}

func (s *sessionStore) create() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	token := hex.EncodeToString(b)
	s.mu.Lock()
	s.sessions[token] = time.Now().Add(24 * time.Hour)
	s.mu.Unlock()
	return token
}

func (s *sessionStore) valid(token string) bool {
	if token == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[token]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(s.sessions, token)
		return false
	}
	return true
}

func (s *sessionStore) revoke(token string) {
	s.mu.Lock()
	delete(s.sessions, token)
	s.mu.Unlock()
}

// ---- login rate limiting (in-memory, stdlib only) ----

// 同一 IP 在 15 分钟内连续登录失败 5 次后锁定 15 分钟，
// 防止针对默认密码 / 弱密码的反复试密码。成功登录会清零计数。
const (
	loginMaxAttempts    = 5
	loginAttemptWindow  = 15 * time.Minute
	loginLockoutMinutes = 15 * time.Minute
)

type loginAttempt struct {
	count        int
	firstSeen    time.Time
	blockedUntil time.Time
}

type loginLimiter struct {
	mu       sync.Mutex
	attempts map[string]*loginAttempt
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{attempts: make(map[string]*loginAttempt)}
}

var loginAttempts = newLoginLimiter()

// cleanupLocked 删除已过期且未被锁定的旧记录，避免 map 无限增长。
func (l *loginLimiter) cleanupLocked(now time.Time) {
	for ip, a := range l.attempts {
		if now.After(a.blockedUntil) && now.Sub(a.firstSeen) > loginAttemptWindow {
			delete(l.attempts, ip)
		}
	}
}

func (l *loginLimiter) allow(ip string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cleanupLocked(now)
	a, ok := l.attempts[ip]
	if !ok {
		return true
	}
	if now.Before(a.blockedUntil) {
		return false
	}
	if a.count >= loginMaxAttempts && now.Sub(a.firstSeen) <= loginAttemptWindow {
		a.blockedUntil = now.Add(loginLockoutMinutes)
		return false
	}
	return true
}

func (l *loginLimiter) recordFailure(ip string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cleanupLocked(now)
	a, ok := l.attempts[ip]
	if !ok || now.Sub(a.firstSeen) > loginAttemptWindow {
		a = &loginAttempt{firstSeen: now}
		l.attempts[ip] = a
	}
	a.count++
	if a.count >= loginMaxAttempts {
		a.blockedUntil = now.Add(loginLockoutMinutes)
	}
}

func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, ip)
}

// clientIP 优先取 X-Forwarded-For 的第一项（部署在反代后时
// RemoteAddr 只是反代地址），否则取 RemoteAddr 的 host 部分。
func clientIP(r *http.Request) string {
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		if ip := strings.TrimSpace(strings.Split(fwd, ",")[0]); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ---- upstream proxy API ----

type upstreamResp struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		Proxies []string `json:"proxies"`
		Count   int      `json:"count"`
	} `json:"data"`
}

// fetchBatch: 单次上游调用，最多 20 条，返回裸 ip:port 和耗时
func fetchBatch(protocol, country string) ([]string, time.Duration, error) {
	start := time.Now()
	q := url.Values{}
	q.Set("protocol", protocol)
	q.Set("count", strconv.Itoa(upstreamBatch))
	if country != "" {
		q.Set("country_code", country)
	}
	u := upstreamAPI + "?" + q.Encode()

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Get(u)
	if err != nil {
		return nil, time.Since(start), fmt.Errorf("upstream request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, time.Since(start), fmt.Errorf("read upstream response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, time.Since(start), fmt.Errorf("upstream returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var parsed upstreamResp
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, time.Since(start), fmt.Errorf("parse upstream response: %w", err)
	}
	if parsed.Code != 200 {
		return nil, time.Since(start), fmt.Errorf("upstream error %d: %s", parsed.Code, parsed.Message)
	}
	return parsed.Data.Proxies, time.Since(start), nil
}

type batchResult struct {
	proxies []string
	dur     time.Duration
	err     error
}

// fetchOneProtocol: 为单个协议拉 want 条（分多次 20 条并行调用，去重）。
// 返回带协议前缀的行、拉取到的原始条数、平均单次耗时。
func fetchOneProtocol(protocol, country string, want int) (lines []string, totalRaw int, avgMs int64, err error) {
	if want <= 0 {
		return nil, 0, 0, nil
	}
	calls := (want + upstreamBatch - 1) / upstreamBatch
	if calls > maxCalls {
		calls = maxCalls
	}
	ch := make(chan batchResult, calls)
	for i := 0; i < calls; i++ {
		go func() {
			p, d, e := fetchBatch(protocol, country)
			ch <- batchResult{p, d, e}
		}()
	}
	seen := make(map[string]bool)
	var totalDur time.Duration
	var okCalls int
	var firstErr error
	for i := 0; i < calls; i++ {
		r := <-ch
		if r.err != nil {
			if firstErr == nil {
				firstErr = r.err
			}
			continue
		}
		okCalls++
		totalDur += r.dur
		for _, p := range r.proxies {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			totalRaw++
			if seen[p] {
				continue
			}
			seen[p] = true
			lines = append(lines, protocol+"://"+p)
			if len(lines) >= want {
				break
			}
		}
	}
	if len(lines) == 0 && firstErr != nil {
		return nil, 0, 0, firstErr
	}
	if okCalls > 0 {
		avgMs = totalDur.Milliseconds() / int64(okCalls)
	}
	return lines, totalRaw, avgMs, nil
}

// fetchProxies: 拉取 count 条。协议为 all 时把数量平分到 http/https/socks4/socks5
// 各自拉取，这样每条的协议前缀才是真实的（上游 all 不返回每条的协议）。
func fetchProxies(protocol, country string, count int) (lines []string, totalRaw int, avgMs int64, err error) {
	if protocol != "all" {
		return fetchOneProtocol(protocol, country, count)
	}
	// 平分到 4 个协议，余数分给前面的
	per := count / len(allProtocols)
	rem := count % len(allProtocols)
	type protoResult struct {
		lines    []string
		totalRaw int
		avgMs    int64
		err      error
	}
	ch := make(chan protoResult, len(allProtocols))
	for i, p := range allProtocols {
		want := per
		if i < rem {
			want++
		}
		go func(proto string, w int) {
			l, t, a, e := fetchOneProtocol(proto, country, w)
			ch <- protoResult{l, t, a, e}
		}(p, want)
	}
	var totalDurMs int64
	var okProtos int
	var firstErr error
	for i := 0; i < len(allProtocols); i++ {
		r := <-ch
		if r.err != nil {
			if firstErr == nil {
				firstErr = r.err
			}
			continue
		}
		okProtos++
		totalDurMs += r.avgMs
		totalRaw += r.totalRaw
		lines = append(lines, r.lines...)
	}
	if len(lines) == 0 && firstErr != nil {
		return nil, 0, 0, firstErr
	}
	if okProtos > 0 {
		avgMs = totalDurMs / int64(okProtos)
	}
	return lines, totalRaw, avgMs, nil
}

// ---- handlers ----

var cfg config
var sessions *sessionStore

func authed(r *http.Request) bool {
	c, err := r.Cookie("session")
	if err != nil {
		return false
	}
	return sessions.valid(c.Value)
}

func handleIndex(w http.ResponseWriter, r *http.Request) {
	if !authed(r) {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, indexHTML)
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, loginHTML)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	user := r.FormValue("username")
	pass := r.FormValue("password")
	ip := clientIP(r)
	if !loginAttempts.allow(ip) {
		http.Error(w, "too many login attempts, please try again later", http.StatusTooManyRequests)
		return
	}
	if user != cfg.user || pass != cfg.pass {
		loginAttempts.recordFailure(ip)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, strings.Replace(loginHTML, "<!--ERROR-->", `<p class="error">用户名或密码错误</p>`, 1))
		return
	}
	loginAttempts.reset(ip)
	token := sessions.create()
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})
	http.Redirect(w, r, "/", http.StatusFound)
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("session"); err == nil {
		sessions.revoke(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:   "session",
		Value:  "",
		Path:   "/",
		MaxAge: -1,
	})
	http.Redirect(w, r, "/login", http.StatusFound)
}

type fetchReq struct {
	Protocol string `json:"protocol"`
	Country  string `json:"country"`
	Count    int    `json:"count"`
}

type fetchResp struct {
	OK        bool     `json:"ok"`
	Lines     []string `json:"lines,omitempty"`
	Count     int      `json:"count,omitempty"`
	Total     int      `json:"total,omitempty"`
	AvgMs     int64    `json:"avgMs,omitempty"`
	FetchedAt string   `json:"fetchedAt,omitempty"`
	Error     string   `json:"error,omitempty"`
	Note      string   `json:"note,omitempty"`
}

func handleFetch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		writeJSON(w, fetchResp{OK: false, Error: "method not allowed"})
		return
	}
	if !authed(r) {
		w.WriteHeader(http.StatusUnauthorized)
		writeJSON(w, fetchResp{OK: false, Error: "unauthorized, please login"})
		return
	}
	var req fetchReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, fetchResp{OK: false, Error: "invalid json: " + err.Error()})
		return
	}
	protocol := strings.ToLower(strings.TrimSpace(req.Protocol))
	if !validProtocols[protocol] {
		writeJSON(w, fetchResp{OK: false, Error: "protocol must be http, https, socks4 or socks5"})
		return
	}
	count := req.Count
	if count < 1 {
		count = 1
	}
	if count > maxCount {
		count = maxCount
	}
	country := strings.ToUpper(strings.TrimSpace(req.Country))
	if country == "ANY" || country == "" {
		country = ""
	} else if !countryRe.MatchString(country) {
		writeJSON(w, fetchResp{OK: false, Error: "country must be a 2-letter code (e.g. HK, US, SG)"})
		return
	}

	lines, totalRaw, avgMs, err := fetchProxies(protocol, country, count)
	if err != nil {
		writeJSON(w, fetchResp{OK: false, Error: err.Error()})
		return
	}
	note := ""
	if len(lines) < count {
		note = fmt.Sprintf("上游去重后只拿到 %d 条（要了 %d 条），可再点一次获取补齐。", len(lines), count)
	}
	writeJSON(w, fetchResp{
		OK:        true,
		Lines:     lines,
		Count:     len(lines),
		Total:     totalRaw,
		AvgMs:     avgMs,
		FetchedAt: time.Now().Format("15:04:05"),
		Note:      note,
	})
}

// ---- 单个代理连通性测试：TCP 建连测延迟（只测端口通不通，不验证代理协议） ----

type testReq struct {
	Proxy string `json:"proxy"`
}

type testResp struct {
	OK    bool   `json:"ok"`
	Ms    int64  `json:"ms"`
	Error string `json:"error,omitempty"`
}

func handleTest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		writeJSON(w, testResp{OK: false, Error: "method not allowed"})
		return
	}
	if !authed(r) {
		w.WriteHeader(http.StatusUnauthorized)
		writeJSON(w, testResp{OK: false, Error: "unauthorized, please login"})
		return
	}
	var req testReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, testResp{OK: false, Error: "invalid json"})
		return
	}
	addr := strings.TrimSpace(req.Proxy)
	for _, p := range []string{"http://", "https://", "socks4://", "socks5://"} {
		addr = strings.TrimPrefix(addr, p)
	}
	if !strings.Contains(addr, ":") {
		writeJSON(w, testResp{OK: false, Error: "bad proxy address"})
		return
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		writeJSON(w, testResp{OK: false, Error: "connect failed"})
		return
	}
	conn.Close()
	writeJSON(w, testResp{OK: true, Ms: time.Since(start).Milliseconds()})
}

func writeJSON(w http.ResponseWriter, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func main() {
	cfg = loadConfig()
	sessions = newSessionStore()

	mux := http.NewServeMux()
	mux.HandleFunc("/", handleIndex)
	mux.HandleFunc("/login", handleLogin)
	mux.HandleFunc("/logout", handleLogout)
	mux.HandleFunc("/api/fetch", handleFetch)
	mux.HandleFunc("/api/test", handleTest)

	addr := "0.0.0.0:" + cfg.port
	log.Printf("fetcher listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}

// ---- HTML ----

const loginHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>登录</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:linear-gradient(160deg,#e7f4ea,#f6faf6 60%,#eef7f0);color:#1e3a2f;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.card{background:#fff;padding:36px 32px;border-radius:20px;width:320px;box-shadow:0 12px 40px rgba(46,125,80,.14)}
label{display:block;font-size:13px;margin:14px 0 5px;color:#5b7d68}
label:first-child{margin-top:0}
input{width:100%;box-sizing:border-box;padding:11px 12px;border:1px solid #cfe3d4;border-radius:10px;background:#f7fbf8;font-size:15px;color:#1e3a2f}
input:focus{outline:2px solid #9ed0ae;border-color:#7cc194}
button{width:100%;margin-top:22px;padding:12px;border:0;border-radius:10px;background:#2f9e6e;color:#fff;font-size:15px;cursor:pointer}
button:hover{background:#27875e}
.error{color:#d64545;font-size:14px;text-align:center}
</style>
</head>
<body>
<div class="card">
<!--ERROR-->
<form method="post" action="/login">
<label>用户名</label>
<input name="username" autocomplete="username" required>
<label>密码</label>
<input name="password" type="password" autocomplete="current-password" required>
<button type="submit">登录</button>
</form>
</div>
</body>
</html>`

const indexHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>代理池 - 免费代理服务器列表</title>
<style>
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;color:#1e3a2f;background:linear-gradient(160deg,#e6f3e9,#f5faf6 55%,#eaf6ee);min-height:100vh;padding:28px 16px 48px}
.wrap{max-width:1080px;margin:0 auto;background:#fff;border-radius:24px;box-shadow:0 16px 48px rgba(46,125,80,.12);padding:40px 44px 36px}
.topbar{display:flex;justify-content:flex-end}
.topbar a{color:#7a9a86;font-size:13px;text-decoration:none}
.topbar a:hover{color:#1d7a4c}
h1{text-align:center;font-size:42px;margin:6px 0 10px;color:#1d7a4c;letter-spacing:6px;font-weight:700}
.subtitle{text-align:center;font-size:19px;color:#2c4a38;margin:0 0 6px}
.tagline{text-align:center;font-size:14px;color:#8aa693;margin:0 0 30px}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:18px;margin-bottom:22px}
.stat{background:#f2f9f4;border-left:4px solid #43a047;border-radius:14px;padding:18px 22px}
.stat .label{font-size:14px;color:#6b8f7a;margin-bottom:8px}
.stat .value{font-size:32px;font-weight:700;color:#1d7a4c}
.stat .value small{font-size:14px;font-weight:400;color:#6b8f7a;margin-left:4px}
.actions{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:18px}
.btn{padding:11px 22px;border-radius:999px;font-size:15px;cursor:pointer;border:1px solid transparent}
.btn-primary{background:#2f9e6e;color:#fff;border-color:#2f9e6e}
.btn-primary:hover{background:#27875e}
.btn-ghost{background:#fff;color:#2c4a38;border-color:#cfe3d4}
.btn-ghost:hover{border-color:#2f9e6e;color:#1d7a4c}
.btn:disabled{opacity:.55;cursor:not-allowed}
.filterbar{display:flex;gap:14px;align-items:center;flex-wrap:wrap;background:#f7fbf8;border:1px solid #dcefe2;border-radius:16px;padding:16px 20px;margin-bottom:20px}
.filterbar .field{display:flex;align-items:center;gap:8px}
.filterbar label{font-size:14px;color:#5b7d68;white-space:nowrap}
select,input[type=number]{padding:9px 12px;border:1px solid #cfe3d4;border-radius:10px;background:#fff;font-size:15px;color:#1e3a2f}
select:focus,input[type=number]:focus{outline:2px solid #9ed0ae;border-color:#7cc194}
input[type=number]{width:96px}
.linkbtn{background:none;border:0;color:#2f9e6e;font-size:14px;cursor:pointer;text-decoration:underline;text-underline-offset:3px;padding:6px}
.linkbtn:hover{color:#1d7a4c}
.status{font-size:14px;color:#6b8f7a;margin:0 0 14px;min-height:20px}
.status.err{color:#d64545}
table{width:100%;border-collapse:collapse;font-size:14px}
thead th{background:#e8f5ec;color:#2c4a38;text-align:left;padding:12px 14px;font-weight:600;border-bottom:1px solid #d5e8db}
thead th:first-child{border-radius:10px 0 0 0}
thead th:last-child{border-radius:0 10px 0 0}
tbody td{padding:11px 14px;border-bottom:1px solid #eef5f0;color:#2c4a38}
tbody tr:hover{background:#f6fbf7}
tbody tr:last-child td{border-bottom:0}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px}
.badge{display:inline-block;padding:3px 12px;border-radius:999px;font-size:12px;font-weight:600}
.badge-http{background:#d9f2e2;color:#1e7d46}
.badge-https{background:#dbeafe;color:#1d4ed8}
.badge-socks5{background:#ede9fe;color:#6d28d9}
.badge-socks4{background:#fef3c7;color:#92400e}
.st-ok{color:#1e7d46;font-weight:600}
.st-bad{color:#d64545;font-weight:600}
.st-mut{color:#9db3a5}
.mini{padding:6px 14px;border-radius:999px;font-size:13px;cursor:pointer;border:1px solid #cfe3d4;background:#fff;color:#2c4a38;margin-right:6px}
.mini:hover{border-color:#2f9e6e;color:#1d7a4c}
.mini.primary{background:#2f9e6e;border-color:#2f9e6e;color:#fff}
.mini.primary:hover{background:#27875e}
.empty{padding:36px 0;text-align:center;color:#9db3a5;font-size:14px}
@media (max-width:720px){
  .wrap{padding:28px 18px}
  h1{font-size:32px;letter-spacing:3px}
  .stats{grid-template-columns:1fr}
  .tablewrap{overflow-x:auto}
  table{min-width:720px}
}
</style>
</head>
<body>
<div class="wrap">
<div class="topbar"><a href="/logout">退出登录</a></div>
<h1>代理池</h1>
<p class="subtitle">免费代理服务器列表</p>
<p class="tagline">清新可用 · 即测即用</p>

<div class="stats">
  <div class="stat"><div class="label">可用代理</div><div class="value" id="statAvail">—</div></div>
  <div class="stat"><div class="label">总代理数</div><div class="value" id="statTotal">—</div></div>
  <div class="stat"><div class="label">平均响应时间</div><div class="value" id="statAvg">—</div></div>
</div>

<div class="actions">
  <button class="btn btn-primary" id="copyAllBtn">复制所有代理</button>
  <button class="btn btn-ghost" id="dlBtn">下载 .txt</button>
</div>

<div class="filterbar">
  <div class="field"><label>协议</label>
    <select id="protocol">
      <option value="all">全部</option>
      <option value="http">HTTP</option>
      <option value="https">HTTPS</option>
      <option value="socks5">SOCKS5</option>
      <option value="socks4">SOCKS4</option>
    </select>
  </div>
  <div class="field"><label>国家/地区</label>
    <select id="country">
      <option value="">全部</option>
      <option value="HK">香港 HK</option>
      <option value="SG">新加坡 SG</option>
      <option value="JP">日本 JP</option>
      <option value="KR">韩国 KR</option>
      <option value="US">美国 US</option>
      <option value="GB">英国 GB</option>
      <option value="DE">德国 DE</option>
      <option value="FR">法国 FR</option>
      <option value="NL">荷兰 NL</option>
      <option value="CA">加拿大 CA</option>
      <option value="AU">澳大利亚 AU</option>
      <option value="BR">巴西 BR</option>
      <option value="IN">印度 IN</option>
      <option value="TR">土耳其 TR</option>
      <option value="ID">印尼 ID</option>
      <option value="TH">泰国 TH</option>
      <option value="VN">越南 VN</option>
      <option value="MY">马来西亚 MY</option>
      <option value="PH">菲律宾 PH</option>
    </select>
  </div>
  <div class="field"><label>数量</label>
    <input id="count" type="number" min="1" max="200" value="10">
  </div>
  <button class="btn btn-primary" id="fetchBtn">获取代理</button>
  <button class="linkbtn" id="resetBtn">清除筛选</button>
</div>

<p class="status" id="status">数据来源 proxy.scdn.io（免费公共代理池，无账号密码）。数量最多 200 条，上游单次只给 20 条，会自动分多次拉取去重。</p>

<div class="tablewrap">
<table>
<thead>
<tr><th>IP地址</th><th>端口</th><th>协议</th><th>国家/地区</th><th>响应时间</th><th>最后验证</th><th>状态</th><th>操作</th></tr>
</thead>
<tbody id="tbody">
<tr><td colspan="8"><div class="empty">点「获取代理」后，列表会显示在这里。</div></td></tr>
</tbody>
</table>
</div>
</div>

<script>
const $ = id => document.getElementById(id);
const countryNames = {HK:'香港',SG:'新加坡',JP:'日本',KR:'韩国',US:'美国',GB:'英国',DE:'德国',FR:'法国',NL:'荷兰',CA:'加拿大',AU:'澳大利亚',BR:'巴西',IN:'印度',TR:'土耳其',ID:'印尼',TH:'泰国',VN:'越南',MY:'马来西亚',PH:'菲律宾'};
let rows = []; // {line, ip, port, proto, country, ms, status, fetchedAt}
let fetchedAt = '';

function esc(s){ return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }

function badgeClass(proto){
  const p = proto.toLowerCase();
  if (p === 'http') return 'badge-http';
  if (p === 'https') return 'badge-https';
  if (p === 'socks5') return 'badge-socks5';
  return 'badge-socks4';
}

function render(){
  const tb = $('tbody');
  if (!rows.length) {
    tb.innerHTML = '<tr><td colspan="8"><div class="empty">点「获取代理」后，列表会显示在这里。</div></td></tr>';
    return;
  }
  tb.innerHTML = rows.map((r, i) => {
    const ms = r.ms == null ? '<span class="st-mut">-</span>' : r.ms + ' ms';
    const st = r.status === 'ok' ? '<span class="st-ok">可用</span>'
      : r.status === 'bad' ? '<span class="st-bad">超时</span>'
      : '<span class="st-mut">-</span>';
    return '<tr>' +
      '<td class="mono">' + esc(r.ip) + '</td>' +
      '<td class="mono">' + esc(r.port) + '</td>' +
      '<td><span class="badge ' + badgeClass(r.proto) + '">' + esc(r.proto.toUpperCase()) + '</span></td>' +
      '<td>' + esc(r.countryName) + '</td>' +
      '<td>' + ms + '</td>' +
      '<td class="mono">' + esc(r.fetchedAt) + '</td>' +
      '<td>' + st + '</td>' +
      '<td><button class="mini" data-test="' + i + '">测试</button><button class="mini primary" data-copy="' + i + '">复制</button></td>' +
      '</tr>';
  }).join('');
}

function setStatus(msg, isErr){
  const el = $('status');
  el.textContent = msg;
  el.className = 'status' + (isErr ? ' err' : '');
}

$('fetchBtn').addEventListener('click', async () => {
  const btn = $('fetchBtn');
  btn.disabled = true;
  setStatus('正在获取…（数量大时会分多次拉取，请稍等）');
  try {
    const protocol = $('protocol').value;
    const country = $('country').value;
    const count = parseInt($('count').value, 10) || 10;
    const res = await fetch('/api/fetch', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({protocol, country, count})
    });
    if (res.status === 401) { location.href = '/login'; return; }
    const data = await res.json();
    if (!data.ok) { setStatus('失败：' + data.error, true); return; }
    fetchedAt = data.fetchedAt || '';
    const cname = country ? (countryNames[country] || country) : '-';
    rows = (data.lines || []).map(line => {
      const m = line.match(/^([a-z0-9]+):\/\/([^:]+):(\d+)$/i);
      if (!m) return {line, ip: line, port: '-', proto: protocol === 'all' ? 'http' : protocol, countryName: cname, ms: null, status: '', fetchedAt};
      return {line, ip: m[2], port: m[3], proto: m[1], countryName: cname, ms: null, status: '', fetchedAt};
    });
    render();
    $('statAvail').innerHTML = data.count;
    $('statTotal').innerHTML = data.total;
    $('statAvg').innerHTML = (data.avgMs || 0) + '<small> ms</small>';
    setStatus(data.note ? ('获取成功，共 ' + data.count + ' 条。' + data.note) : ('获取成功，共 ' + data.count + ' 条。'));
  } catch (e) {
    setStatus('请求失败：' + e.message, true);
  } finally {
    btn.disabled = false;
  }
});

$('resetBtn').addEventListener('click', () => {
  $('protocol').value = 'all';
  $('country').value = '';
  $('count').value = 10;
  rows = [];
  render();
  $('statAvail').textContent = '—';
  $('statTotal').textContent = '—';
  $('statAvg').textContent = '—';
  setStatus('已清除筛选。');
});

function allLines(){ return rows.map(r => r.line).join('\n'); }

$('copyAllBtn').addEventListener('click', async () => {
  const t = allLines();
  if (!t) { setStatus('还没有代理可复制，先点「获取代理」。', true); return; }
  try { await navigator.clipboard.writeText(t); setStatus('已复制 ' + rows.length + ' 条到剪贴板。'); }
  catch (e) {
    const ta = document.createElement('textarea');
    ta.value = t; document.body.appendChild(ta); ta.select();
    document.execCommand('copy'); document.body.removeChild(ta);
    setStatus('已复制 ' + rows.length + ' 条到剪贴板。');
  }
});

$('dlBtn').addEventListener('click', () => {
  const t = allLines();
  if (!t) { setStatus('还没有代理可下载，先点「获取代理」。', true); return; }
  const blob = new Blob([t], {type: 'text/plain;charset=utf-8'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'proxies.txt';
  a.click();
  URL.revokeObjectURL(a.href);
});

$('tbody').addEventListener('click', async (e) => {
  const t = e.target;
  if (t.dataset.copy !== undefined) {
    const r = rows[parseInt(t.dataset.copy, 10)];
    if (!r) return;
    try { await navigator.clipboard.writeText(r.line); setStatus('已复制 ' + r.line); }
    catch (err) { setStatus('复制失败', true); }
    return;
  }
  if (t.dataset.test !== undefined) {
    const idx = parseInt(t.dataset.test, 10);
    const r = rows[idx];
    if (!r) return;
    t.disabled = true;
    t.textContent = '测中…';
    try {
      const res = await fetch('/api/test', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({proxy: r.line})
      });
      if (res.status === 401) { location.href = '/login'; return; }
      const data = await res.json();
      if (data.ok) { r.ms = data.ms; r.status = 'ok'; }
      else { r.ms = null; r.status = 'bad'; }
      render();
    } catch (err) {
      r.status = 'bad';
      render();
    }
  }
});
</script>
</body>
</html>`
