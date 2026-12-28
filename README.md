# telegram-webproxy

Telegram Web 代理的服务器版本，用 Rust 重写自 Cloudflare Worker 脚本 `telegram_webproxy.js`。Telegram 客户端无需改动。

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
| `SECRET` | 必填。MTProto 代理密钥，32 位十六进制，可带 `dd` / `ee` / `ef` 前缀。推荐 `dd`，客户端会随机填充包长 |
| `BOOT` | 必填。签发令牌的密钥，任意随机字符串 |
| `LISTEN` | 监听地址，默认 `127.0.0.1:8080` |
| `FALLBACK_UPSTREAM` | 伪装网站的地址，格式为 `http://主机:端口`。不设置时，网站的所有页面都是 404 |
| `HEALTH_LISTEN` | 健康检查的监听地址，如 `127.0.0.1:8082`。不设置则不提供 |
| `API_PREFIX` | 桥接页面所用接口的路径前缀，默认 `/events` |
| `LEGACY_API` | 设为 `1` 时同时提供 Worker 版的 `/api/v1/*` 接口，默认关闭，见[下文](#与-worker-版本的差异) |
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
curl http://127.0.0.1:8082/health      # {"ok":true}
```

再准备一个伪装网站，放在 `/var/www/site`，至少包括 `index.html`、`404.html`、`favicon.ico` 和 `robots.txt`。内容要真实、独特，不要使用现成的演示页面。

然后配置反向代理，任选其一。两份示例都包含了提供伪装网站的部分：

- Caddy：[`deploy/Caddyfile.example`](deploy/Caddyfile.example)，自动申请证书
- nginx：[`deploy/nginx.conf.example`](deploy/nginx.conf.example)，需自备证书

使用其他反向代理时，必须原样传递 `Host` 头并支持 WebSocket。空闲的连接每隔 25 到 55 秒（随机）有一次消息，反向代理的空闲超时要大于 55 秒。

### 伪装网站

除了带有效签名或令牌的代理请求，其他请求（包括方法、请求头和正文）都原样转发到 `FALLBACK_UPSTREAM`，响应也原样返回。因此用错误的 `bridge`、令牌或方法探测代理接口，得到的结果与访问这个网站上任意不存在的页面相同。

- `FALLBACK_UPSTREAM` 也可以指向其他正在运行的网站程序，但不支持该网站自己的 WebSocket。
- 不要在反向代理中单独屏蔽 `/health` 等路径，返回的错误页与网站不一致反而会暴露它们。主端口本来就不提供 `/health`。
- 请求地址中带有 `bridge` 签名，反向代理和伪装网站都不应把它写入访问日志。示例配置已处理。
- 域名会随证书公开，不要包含 `tg`、`proxy`、`vpn` 等字样。

## 与 Worker 版本的差异

- 没有固定的占位页面和空白 404，改为转发到伪装网站。
- 主端口不再提供 `/health`，改由 `HEALTH_LISTEN` 指定的端口提供。
- 缺少 `SECRET` 或 `BOOT` 时拒绝启动，而不是对每个请求返回 500。
- 结束 session 时立即断开它的所有连接，不再等客户端下次发送数据。
- 主动清理 120 秒没有响应的客户端连接。
- 弱化流量特征：ping 的间隔和长度随机；`WINDOW` 帧合并返还，并尽量由下行数据捎带；下行帧大小随机。
- session 的连接数上限在整个进程内生效，不再受 Worker 多实例影响。

桥接页面与服务端之间改用新的协议：

- 所有流共用 1 到 3 条 WebSocket，不再每条流各建一条。前一条连接上的流较多时才增加，并且同一时刻只建立一条。
- 短消息都带有随机长度的填充，打开流的消息与握手数据合并发送。页面本身的长度也是随机的。
- 只要页面还有连接，服务端就会不断下发新的 session 令牌（有效期仍为 5 分钟），不再出现到期后全部断开重连的情况。
- 接口路径、子协议和响应头中不再有代理字样，路径前缀可以用 `API_PREFIX` 修改。伪装网站本身有 `/events` 页面时应当修改。

桥接页面由服务端下发，升级后自动使用新协议。如果有程序不经过页面、直接用 `BOOT` 调用 `/api/v1/session` 和 `/api/v1/ws`，需要设置 `LEGACY_API=1`。

## 测试

```sh
docker run --rm -v "$PWD":/src -w /src -e CARGO_TARGET_DIR=/tmp/target rust:1.100-alpine cargo test
```
