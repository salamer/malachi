# Malachi

给 Apple Silicon、macOS 14 及以上用的代理客户端，用来替换 Surge 和 Clash Verge。SwiftUI 画窗口和菜单栏，Rust 内核做配置、路由、DNS 和代理协议。内核是自己写的，不链接 Mihomo。

## 进程里有两块

同一个进程。Swift 启动时调用 `malachi_init`，Rust 在里面建一个 Tokio 运行时和唯一的 `Engine`。界面在主线程上提交命令就返回，不等待网络。

```
SwiftUI
  提交 ClientMessage（带 request_id）
  用 pipe 的读端被唤醒后 poll
        │
        ▼
malachi-ffi
  解码 Protobuf，丢进 Tokio
  应答和事件都放进同一条队列
        │
        ▼
Engine
  监听、选路、出站、流量、系统代理
```

控制命令和应答用同一个 `request_id`。`request_id` 为 0 的消息是内核主动推的事件：流量、连接、日志、测速。Swift 用非阻塞 pipe 加 `DispatchSource` 收这些字节，再在主线程上更新界面。

## 一条连接怎么走

应用连到本机端口。默认只绑 `127.0.0.1`，打开「允许局域网」才绑所有地址。

1. 入站读出目标地址。HTTP 走 CONNECT 或绝对 URL，SOCKS5 走 TCP 或 UDP，混合端口先看第一个字节再交给其中一种。
2. 如果目标是 Fake IP，先换回原来的域名。
3. 按当前模式选出口。`rule` 按规则，`global` 走 GLOBAL，`direct` 全部直连。没写 GLOBAL 时会补一个手动选择组。规则都没命中就记一条日志并走 DIRECT。
4. 这条连接拿到当时的 `Runtime`，再拨号。拨号失败就关掉这条连接并记日志，不会悄悄改成直连。
5. TCP 在入站和出站之间双向拷贝。UDP 按目标地址收发。流量记在连接上，和选路分开。

热重载不会取消已经在跑的 TCP 任务，那些任务拿着旧的 `Runtime`。新连接才用新配置。

## 配置怎么换

YAML 先完整解析并编译成 `Runtime`。不认识的代理类型、规则、策略组，以及会改变行为的字段（`tun`、`vmess`、`geoip` / `geosite`、规则集、插件、REALITY、非 TCP 传输、`dialer-proxy`、`respect-rules: true`、Shadowsocks 2022 的 iPSK）直接报错。只影响显示的字段记一条警告，然后忽略。

代理已经在跑时，先尝试绑定新的监听和 DNS。绑定失败就丢掉新套接字，把 `Runtime` 换回去，旧端口继续听。绑定成功才关掉不再需要的旧监听。

停止会取消连接，并在系统代理是本次打开的时候把它恢复。改系统代理之前会把原来的 `networksetup` 结果写到 `~/Library/Application Support/Malachi/system-proxy-backup.json`。

## 代码放在哪

| 路径 | 职责 |
| --- | --- |
| `app/Sources/Malachi` | 窗口、菜单栏、配置导入、策略和连接列表 |
| `proto/malachi.proto` | Swift 和 Rust 之间的唯一消息 |
| `core/crates/malachi-ffi` | `malachi_init` / `submit` / `poll` / `free` |
| `core/crates/malachi-core/src/config.rs` | Clash YAML 子集 |
| `core/crates/malachi-core/src/rules.rs` | 规则匹配 |
| `core/crates/malachi-core/src/dns.rs` | DNS 和 Fake IP |
| `core/crates/malachi-core/src/runtime.rs` | 节点、策略组、选路和拨号 |
| `core/crates/malachi-core/src/inbound` | HTTP、SOCKS5、混合端口 |
| `core/crates/malachi-core/src/outbound` | 直连、拒绝、Shadowsocks、Trojan、VLESS、AnyTLS、上游 HTTP / SOCKS5 |
| `core/crates/malachi-core/src/system_proxy.rs` | macOS 系统代理 |
| `core/crates/malachi-testkit` | 独立验收：自己起回显和协议服务端，再走本机代理 |

出站协议各自一个文件。TCP 连接是 `Box<dyn AsyncConn>`。UDP 是一个枚举，按协议收发。AnyTLS 复用最近一条空闲 TLS 会话，流结束把会话放回池里，空闲超时后保留 `min_idle` 条。

策略组有四种：手动选择、按 URL 测速、故障转移、负载均衡。测速和故障转移在后台按间隔跑，不挡转发。

## 故意不做的

TUN、透明代理、VMess、REALITY、Hysteria、TUIC、WireGuard、GeoIP / GeoSite。配置里出现这些会失败，而不是降级。

## 构建和验收

需要 Apple Silicon、macOS 14+、Rust、Swift 命令行工具和 `protoc`。

```bash
./scripts/build-app.sh
open dist/Malachi.app
./scripts/test.sh
```

示例配置：

- `examples/config.yaml`：本机直连，可以马上启动
- `examples/config.full.yaml`：本期支持的节点和策略组写法
