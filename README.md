# fetcher（代理获取工具）

一个单文件 Go 服务：按国家、协议、数量从 proxy.scdn.io（免费公共代理池）拉代理，
批量转成快捷导入格式（`协议://ip:port`，一行一个），复制或下载后直接粘贴到代理导入框。

自带登录页（用户名/密码），防止公网暴露后被人滥用。

## 功能

- 登录页：用户名/密码登录，会话 cookie 有效期 24 小时
- 表单：国家下拉（ISO 两位码）、协议（任意 / HTTP / HTTPS / SOCKS5 / SOCKS4）、数量（1–20）
- 结果：一行一个 `协议://ip:port`，支持一键复制和下载 .txt
- 后端调 proxy.scdn.io 的公开接口（不用 key），再格式化返回

## 环境变量

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `PORT` | 监听端口（Hostless 会自动注入） | `8080` |
| `APP_USER` | 登录用户名 | `admin` |
| `APP_PASS` | 登录密码 | `admin123`（未设置时启动日志会警告） |

## 本地运行

```bash
go build -o fetcher .
PORT=8080 APP_USER=admin APP_PASS=你的密码 ./fetcher
```

打开 http://127.0.0.1:8080 登录使用。

## 部署到 Hostless

1. 把本目录推到一个 GitHub 仓库（只要 `main.go`、`go.mod`、`Dockerfile` 三个文件）。
2. 在 Hostless 控制台新建应用，连上这个仓库。
3. 在应用的环境变量里设置 `APP_USER` 和 `APP_PASS`（改成你自己的，别用默认的）。
4. 部署。应用监听 Hostless 注入的 `PORT`，绑定 `0.0.0.0`，不用数据库，免费池够用。

## 已知限制

- 国家筛选走上游的 `country_code` 参数（ISO 3166-1 两位码，如 CN、HK、US），已实测验证：`country_code=HK` 返回的 IP 归属地确实是香港，`country_code=CN` 确实是中国。
- 单次最多拉 20 条（上游接口上限）。
- 返回的都是免费公共代理，没有账号密码，所以格式里没有 `user:pass@`，只有 `协议://ip:port`。
- 上游是免费公共池，代理质量和存活时间不保证，拿到后建议自己再测一下连通性。
