# telegram-webproxy

Telegram Web 代理的服务器版本，用 Rust 重写自 Cloudflare Worker 脚本 `telegram_webproxy.js`。线上协议与原脚本兼容，客户端无需改动。

```
Telegram 客户端 ── 桥接页面 ──HTTPS/WSS──> 反向代理 ──HTTP/WS──> telegram-webproxy ──WSS──> kwsN.web.telegram.org
```

程序只监听本地 HTTP，TLS 由反向代理负责。客户端固定使用 `https://域名`，因此对外端口必须是 443。

## 编译

只需要 Docker：

```sh
docker build -o dist .
```

得到静态链接的 `dist/telegram-webproxy`，不依赖系统库和 CA 证书，可直接复制到任意 x86_64 Linux 服务器。

## 配置

| 环境变量 | 说明 |
|---|---|
| `SECRET` | 必填。MTProto 代理密钥，32 位十六进制，可带 `dd` / `ee` / `ef` 前缀 |
| `BOOT` | 必填。签发令牌的密钥，任意随机字符串 |
| `LISTEN` | 监听地址，默认 `127.0.0.1:8080` |
| `RUST_LOG` | 日志级别，默认 `info`；`telegram_webproxy=debug` 会记录每条连接 |

从 Worker 迁移时沿用原来的 `SECRET` 和 `BOOT`，并把域名解析到服务器。

## 部署

```sh
sudo install -m 755 dist/telegram-webproxy /usr/local/bin/
sudo install -m 600 deploy/telegram-webproxy.env.example /etc/telegram-webproxy.env
sudoedit /etc/telegram-webproxy.env    # 填写 SECRET 和 BOOT
sudo install -m 644 deploy/telegram-webproxy.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now telegram-webproxy
curl http://127.0.0.1:8080/health      # {"ok":true}
```

然后配置反向代理，任选其一：

- Caddy：[`deploy/Caddyfile.example`](deploy/Caddyfile.example)，自动申请证书
- nginx：[`deploy/nginx.conf.example`](deploy/nginx.conf.example)，需自备证书

使用其他反向代理时，必须原样传递 `Host` 头并支持 WebSocket。空闲连接每 30 秒有一次 ping，反向代理的空闲超时要大于这个值。

## 与 Worker 版本的差异

- 缺少 `SECRET` 或 `BOOT` 时拒绝启动，而不是对每个请求返回 500。
- 结束 session 时立即断开它的所有连接，不再等客户端下次发送数据。
- 主动清理 90 秒没有响应的客户端连接。
- session 的连接数上限和流编号防重用在整个进程内生效，不再受 Worker 多实例影响。

session 令牌有效期与原脚本相同，为 5 分钟。到期后已有连接不受影响，但再开新连接会被拒绝，页面随即断开全部连接，由客户端重新建立。

## 测试

```sh
docker run --rm -v "$PWD":/src -w /src -e CARGO_TARGET_DIR=/tmp/target rust:1.100-alpine cargo test
```
