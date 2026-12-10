# Malachi

给 Apple Silicon、macOS 14 及以上用的代理客户端，用来替换 Surge 和 Clash Verge。SwiftUI 画窗口和菜单栏，Rust 内核做配置、监听、选路、DNS 和出站。内核是自己写的，不链接 Mihomo。

## 进程里有两块

同一个进程。Swift 启动时核对 `malachi_abi_version() == 2`，再调用 `malachi_open`。Rust 在里面建一个 Tokio 运行时和唯一的 `Engine`。界面提交命令后立刻返回，不等待网络。

```
SwiftUI
  提交 ClientMessage（protocol_major = 2，带 request_id）
  读 FD 可读后 poll，直到队列空
        │
        ▼
malachi-ffi
  同步检查并入队，应答和事件合成 PollBatch
        │
        ▼
Engine
  串行处理控制命令
  监听、选路、出站、DNS、系统代理
```

`request_id` 从 1 递增。应答按这个编号兑现。流量、连接、日志和测速走 `PollBatch` 里的事件；流量采样可以合并，不占事件序号。读 FD 只用来唤醒，Swift 不从里面读字节，消息都从 `malachi_poll` 拿。用完的缓冲区交给 `malachi_free`。

退出时先提交 Stop，收完应答，关掉读 FD，再 `malachi_close`。关闭会再停一次内核，并尝试恢复本次接管的系统代理。

## 状态怎么合并

`State.revision` 是这一次打开里的控制状态版本。界面只采纳更新的版本；同一版本可以补上流量。`State.generation` 只在 Apply 成功时加一。已经建立的 TCP 继续用接入时的那一代配置，新连接才走新配置。

Apply、选择节点、切换模式、读取配置分页和测速会带上界面看到的 `if_generation`。还没有配置时显式传 0。对不上就返回冲突，界面重新读状态。

配置目录按页取：节点、策略组、成员、规则、提示用 offset；连接和日志用递减的 ID 光标。实时流量和单条连接、日志、延迟走事件。序号断了或 `dropped_events` 不为 0 时，重新读状态和当前页。

`configured_listen` 是配置里的监听，`active_listen` 是现在真正绑上的地址。绑定失败会留下原来的配置和监听。

## 一条连接怎么走

应用连到本机端口。默认只绑回环地址。HTTP 支持 CONNECT 和绝对形式的 HTTP/1 请求，SOCKS5 支持 TCP 和 UDP，混合端口先看第一个字节。Fake IP 先换回域名，再按规则、全局或直连选出口。没命中规则就记一条日志并走 DIRECT。拨号失败只在声明的自动策略组里换成员，不会悄悄改成直连。

内核协议、Surge 转换和系统代理的细节在 [core/README.md](core/README.md)。Swift 要遵守的消息顺序在 [SWIFT_UI_REQUIREMENTS.md](SWIFT_UI_REQUIREMENTS.md)。

## 代码放在哪

| 路径 | 职责 |
| --- | --- |
| `app/Sources/Malachi` | 窗口、菜单栏、导入、策略、连接和玻璃样式 |
| `app/Sources/Malachi/Generated` | 由 `proto/malachi.proto` 生成的 Swift 消息 |
| `proto/malachi.proto` | v2 消息、分页和事件 |
| `third_party/swift-protobuf` | SwiftProtobuf 1.43.0，和生成器是同一份 |
| `core/crates/malachi-ffi` | C ABI、命令调度和通知 FD |
| `core/crates/malachi-core` | 配置、路由、DNS、出站和系统代理 |
| `core/crates/malachi-testkit` | 独立协议对端和 FFI 验收 |

界面在 macOS 26 及以上使用系统的玻璃效果：侧栏和工具栏交给系统，内容卡片和主按钮用 `glassEffect`、`.glass` 和 `.glassProminent`。更早的系统用材质背景。

## 故意不做的

TUN、透明代理、VMess、REALITY、Hysteria、TUIC、WireGuard、GeoIP、GeoSite、远程规则集。配置里出现这些会失败，而不是降级。

## 构建和验收

需要 Apple Silicon、macOS 14+、Rust 1.100+、Swift 命令行工具和 `protoc`。

```bash
./scripts/build-app.sh
open dist/Malachi.app
./scripts/test.sh
```

示例：

- `examples/config.yaml`：本机直连
- `examples/config.full.yaml`：支持的节点和策略组写法
- `examples/config.surge.conf`：Surge 语法示例，占位地址和凭据
