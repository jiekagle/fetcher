package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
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

var validProtocols = map[string]bool{
	"http":   true,
	"https":  true,
	"socks4": true,
	"socks5": true,
}

var countryRe = regexp.MustCompile(`^[A-Za-z]{2}$`)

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

// ---- upstream proxy API ----

type upstreamResp struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		Proxies []string `json:"proxies"`
		Count   int      `json:"count"`
	} `json:"data"`
}

func fetchProxies(protocol, country string, count int) ([]string, error) {
	q := url.Values{}
	q.Set("protocol", protocol)
	q.Set("count", strconv.Itoa(count))
	if country != "" {
		q.Set("country", country)
	}
	u := upstreamAPI + "?" + q.Encode()

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Get(u)
	if err != nil {
		return nil, fmt.Errorf("upstream request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read upstream response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var parsed upstreamResp
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("parse upstream response: %w", err)
	}
	if parsed.Code != 200 {
		return nil, fmt.Errorf("upstream error %d: %s", parsed.Code, parsed.Message)
	}
	return parsed.Data.Proxies, nil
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
	if user != cfg.user || pass != cfg.pass {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, strings.Replace(loginHTML, "<!--ERROR-->", `<p class="error">用户名或密码错误</p>`, 1))
		return
	}
	token := sessions.create()
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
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
	OK    bool     `json:"ok"`
	Lines []string `json:"lines,omitempty"`
	Count int      `json:"count,omitempty"`
	Error string   `json:"error,omitempty"`
	Note  string   `json:"note,omitempty"`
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
	if count > 500 {
		count = 500
	}
	country := strings.ToUpper(strings.TrimSpace(req.Country))
	if country == "ANY" || country == "" {
		country = ""
	} else if !countryRe.MatchString(country) {
		writeJSON(w, fetchResp{OK: false, Error: "country must be a 2-letter code (e.g. HK, US, SG)"})
		return
	}

	proxies, err := fetchProxies(protocol, country, count)
	if err != nil {
		writeJSON(w, fetchResp{OK: false, Error: err.Error()})
		return
	}
	lines := make([]string, 0, len(proxies))
	for _, p := range proxies {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		lines = append(lines, protocol+"://"+p)
	}
	note := ""
	if country != "" {
		note = "注意：country 参数在 proxy.scdn.io 官方文档里没有列出，已原样传给上游，但无法验证它是否真的按国家筛选，请自行核对返回的 IP 归属。"
	}
	writeJSON(w, fetchResp{OK: true, Lines: lines, Count: len(lines), Note: note})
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

	addr := "0.0.0.0:" + cfg.port
	log.Printf("proxy-fetcher listening on %s", addr)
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
<title>登录 - 代理获取工具</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.card{background:#1e293b;padding:32px;border-radius:12px;width:320px;box-shadow:0 8px 32px rgba(0,0,0,.4)}
h1{font-size:20px;margin:0 0 20px;text-align:center}
label{display:block;font-size:14px;margin:12px 0 4px;color:#94a3b8}
input{width:100%;box-sizing:border-box;padding:10px;border:1px solid #334155;border-radius:8px;background:#0f172a;color:#e2e8f0;font-size:15px}
button{width:100%;margin-top:20px;padding:11px;border:0;border-radius:8px;background:#0ea5e9;color:#fff;font-size:15px;cursor:pointer}
button:hover{background:#0284c7}
.error{color:#f87171;font-size:14px;text-align:center}
</style>
</head>
<body>
<div class="card">
<h1>代理获取工具</h1>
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
<title>代理获取工具</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px}
.wrap{max-width:720px;margin:0 auto}
h1{font-size:22px;margin:0 0 4px}
.sub{color:#94a3b8;font-size:14px;margin-bottom:20px}
.card{background:#1e293b;padding:20px;border-radius:12px;margin-bottom:16px}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:end}
.field{display:flex;flex-direction:column;gap:4px}
label{font-size:13px;color:#94a3b8}
select,input{padding:9px 10px;border:1px solid #334155;border-radius:8px;background:#0f172a;color:#e2e8f0;font-size:15px}
button{padding:10px 18px;border:0;border-radius:8px;background:#0ea5e9;color:#fff;font-size:15px;cursor:pointer}
button:hover{background:#0284c7}
button.secondary{background:#334155}
button.secondary:hover{background:#475569}
textarea{width:100%;box-sizing:border-box;min-height:220px;padding:12px;border:1px solid #334155;border-radius:8px;background:#0f172a;color:#e2e8f0;font-family:ui-monospace,Menlo,monospace;font-size:13px;resize:vertical}
.note{font-size:13px;color:#fbbf24;margin-top:8px}
.status{font-size:14px;margin:8px 0;color:#94a3b8}
.topbar{display:flex;justify-content:space-between;align-items:center}
.topbar a{color:#94a3b8;font-size:14px;text-decoration:none}
.topbar a:hover{color:#e2e8f0}
</style>
</head>
<body>
<div class="wrap">
<div class="topbar"><h1>代理获取工具</h1><a href="/logout">退出登录</a></div>
<p class="sub">数据来源 proxy.scdn.io（免费公共代理池，无账号密码），一键转成快捷导入格式。</p>

<div class="card">
<div class="row">
<div class="field"><label>国家 / 地区</label>
<select id="country">
<option value="">任意</option>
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
<div class="field"><label>协议</label>
<select id="protocol">
<option value="http">HTTP</option>
<option value="https">HTTPS</option>
<option value="socks5">SOCKS5</option>
<option value="socks4">SOCKS4</option>
</select>
</div>
<div class="field"><label>数量（1-500）</label>
<input id="count" type="number" min="1" max="500" value="10">
</div>
<button id="fetchBtn">获取代理</button>
</div>
<p class="status" id="status"></p>
</div>

<div class="card">
<div class="row" style="margin-bottom:10px">
<button class="secondary" id="copyBtn">复制全部</button>
<button class="secondary" id="dlBtn">下载 .txt</button>
<span class="status" id="countLabel"></span>
</div>
<textarea id="result" readonly placeholder="点「获取代理」后，结果会显示在这里，格式：协议://ip:port，一行一个，直接粘贴到快捷导入框。"></textarea>
<p class="note" id="note"></p>
</div>
</div>

<script>
const $ = id => document.getElementById(id);
$('fetchBtn').addEventListener('click', async () => {
  const btn = $('fetchBtn');
  btn.disabled = true;
  $('status').textContent = '正在获取…';
  $('note').textContent = '';
  try {
    const res = await fetch('/api/fetch', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        protocol: $('protocol').value,
        country: $('country').value,
        count: parseInt($('count').value, 10) || 10
      })
    });
    if (res.status === 401) { location.href = '/login'; return; }
    const data = await res.json();
    if (!data.ok) { $('status').textContent = '失败：' + data.error; return; }
    $('result').value = (data.lines || []).join('\n');
    $('countLabel').textContent = '共 ' + data.count + ' 条';
    $('status').textContent = '获取成功';
    if (data.note) $('note').textContent = data.note;
  } catch (e) {
    $('status').textContent = '请求失败：' + e.message;
  } finally {
    btn.disabled = false;
  }
});
$('copyBtn').addEventListener('click', async () => {
  const t = $('result').value;
  if (!t) return;
  try { await navigator.clipboard.writeText(t); $('status').textContent = '已复制到剪贴板'; }
  catch (e) { $('result').select(); document.execCommand('copy'); $('status').textContent = '已复制到剪贴板'; }
});
$('dlBtn').addEventListener('click', () => {
  const t = $('result').value;
  if (!t) return;
  const blob = new Blob([t], {type: 'text/plain;charset=utf-8'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'proxies.txt';
  a.click();
  URL.revokeObjectURL(a.href);
});
</script>
</body>
</html>`
