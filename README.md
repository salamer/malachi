# Malachi

给 Apple Silicon、macOS 14 及以上用的代理客户端，用来替换 Surge 和 Clash Verge。SwiftUI 负责窗口和右上角状态菜单，Rust 内核负责配置、监听、选路、DNS、出站和系统代理。内核是自己写的，不链接 Mihomo。

流量不经过界面。界面和内核在同一个进程里，只通过一条 C ABI 交换 Protobuf 字节。

## 架构

```
+------------------------------------------------------------------+
|                         Malachi.app                              |
|                                                                  |
|  +---------------------------+     +--------------------------+  |
|  | SwiftUI                   |     | NSStatusItem             |  |
|  | 窗口、策略、连接、日志、配置 |     | 屏幕右上角盾牌菜单        |  |
|  +-------------+-------------+     +-------------+------------+  |
|                |                                 |               |
|                +----------------+----------------+               |
|                                 |                                |
|                    串行桥接队列 Bridge                           |
|                    编码 ClientMessage / 解码 PollBatch           |
|                                 |                                |
|                    C ABI  @_silgen_name                          |
|                    open / submit / poll / free / close           |
|                                 |                                |
|  +------------------------------v-----------------------------+  |
|  | libmalachi_ffi.a                                           |  |
|  | 校验、入队、唤醒 FD、把应答和事件收成 PollBatch             |  |
|  +------------------------------+-----------------------------+  |
|                                 |                                |
|  +------------------------------v-----------------------------+  |
|  | malachi-core                                               |  |
|  | Tokio + 一个 Engine                                        |  |
|  | 配置  监听  规则  DNS/Fake IP  策略组  出站  系统代理       |  |
|  +------------------------------------------------------------+  |
+------------------------------------------------------------------+
                                  |
                    本机 HTTP / SOCKS / 混合端口
                                  |
                          系统里的其他 App
```

Swift 启动时核对 `malachi_abi_version() == 2`，再调用 `malachi_open`。Rust 在里面建多线程 Tokio 运行时，并只允许一个打开的句柄。界面提交命令后立刻返回，主线程不等待网络。

```
界面动作
  选节点 / 启动 / 导入配置
        |
        v
Bridge 分配递增且非 0 的 request_id
  写入 protocol_major = 2
  需要时带上界面看到的 if_generation
        |
        v
malachi_submit
  同步检查版本、解码、尝试入队
  返回 0 才表示接受
  调用结束后 Swift 可以丢掉输入字节
        |
        v
Tokio 执行命令
  控制命令按接受顺序做
  Inspect、下载订阅、测速在后台做，可以晚一点回来
        |
        v
往队列放 Reply，或放 Event / Traffic
  队列从空变成非空时，往管道写一个字节
        |
        v
DispatchSource 看到读 FD 可读
  循环 malachi_poll，直到返回 EMPTY
  读 FD 只是信号，Swift 不从里面读字节
  每个缓冲区用完后 malachi_free 一次
        |
        v
按 request_id 兑现应答
  事件按 sequence 合并到界面
```

退出时先提交 Stop 并收完应答，取消 DispatchSource，在它的取消处理里关掉自己的读 FD，再调用 `malachi_close`。Close 会消费句柄，并再尝试恢复本次接管的系统代理。

## 一条连接怎么走

```
浏览器或 App
    |
    |  TCP 连到 127.0.0.1
    v
入站
  HTTP CONNECT / 绝对 URL
  SOCKS5 TCP
  SOCKS5 UDP
  混合端口先看第一个字节
    |
    |  目标若是 Fake IP，先换回域名
    v
选路                          模式
  rule   按规则，未命中则 DIRECT
  global 走 GLOBAL
  direct 全部直连
    |
    v
策略组
  select        用菜单里勾的节点
  url-test      用本组测速结果和容差
  fallback      按顺序选健康成员
  load-balance  轮询，或按主机名做一致性分配
    |
    v
叶节点拨号
  DIRECT / REJECT
  Shadowsocks / Trojan / VLESS / AnyTLS
  上游 HTTP CONNECT / SOCKS5
    |
    v
双向复制
  TCP 半关闭
  UDP 按目标和关联转发
  字节记在这条连接上，和选路分开
```

接入的那一刻，这条连接记下当时的配置代号。热重载之后，旧连接继续用旧配置转发，新连接才用新配置。拨号失败只在声明的自动策略组里换成员。REJECT 结束这条连接。不会悄悄改成直连。

## 配置怎么换

```
YAML 或 Surge 文本
        |
        v
Inspect
  认格式，编译，收集诊断
  不改正在跑的配置
        |
        +-- 不能应用 --> 状态菜单和窗口展示路径、行号
        |
        v
Apply
  解析并编译成新的 Runtime
  先准备新的监听和 DNS 套接字
        |
        +-- 绑定失败 --> 丢掉新套接字，旧代号和旧端口留下
        |
        v
发布这一代
  generation + 1
  换上新路由和 DNS
  撤掉不再需要的旧监听
        |
        v
已经在跑的 TCP 不动
新连接走新配置
```

`revision` 是这一次打开里的控制状态版本。界面只采纳更新的版本，同一版本可以补流量。`generation` 只在 Apply 成功时加一。

Apply、选择节点、切换模式、读取配置分页和测速会带上界面看到的 `if_generation`。还没有配置时显式传 0。对不上就返回冲突，界面重新读状态，不把过期的选择写进去。

目录按页拿。节点、策略组、成员、规则和提示用 `offset`。连接和日志用递减的 ID 光标。流量、单条连接、日志和延迟走事件。序号断了，或 `dropped_events` 不为 0，就重新读状态和当前页。

`configured_listen` 是配置里的监听。`active_listen` 是现在真正绑上的地址。端口 0 表示关掉。覆盖字段缺席时沿用 YAML。

## 功能

右上角状态菜单是日常入口，顺序接近 ClashX：

```
盾牌  ↓12K ↑1K          没在跑时只有盾牌
 |
 +-- 出站模式（规则判断）
 |     规则判断
 |     全局连接
 |     直接连接
 +-- 启动 / 停止
 +-- 手动组在前，自动组在后
 |     组名在左，当前节点在右
 |     GLOBAL 只在全局模式出现
 |     手动组：测速，然后勾选节点
 |     自动组：重新测速，节点不能手选
 |     延迟：300ms 内绿色，更慢橙色，失败红色
 +-- 配置
 |     已保存的配置，当前项打勾
 |     打开配置文件夹
 |     重新加载配置文件
 +-- 连接、复制终端代理命令
 +-- 允许局域网、系统代理、日志级别
 +-- 打开主窗口、退出
```

主窗口用来看概况、策略、连接、规则、日志，以及导入和订阅。内容区是不透明的系统底色。侧栏和工具栏用系统自己的玻璃，卡片不再整页透出桌面。

| 能力 | 行为 |
| --- | --- |
| 入站 | HTTP CONNECT、绝对形式的 HTTP/1、SOCKS5 TCP/UDP、混合端口。默认只听回环 |
| 模式 | `rule`、`global`、`direct`。缺省时补一个 GLOBAL 手动组 |
| 策略组 | `select`、`url-test`、`fallback`、`load-balance`。组可以嵌套，循环会报错 |
| 规则 | 域名、CIDR、端口、入站端口、网络、MATCH。目标 IP 规则可以 `no-resolve`。未命中记日志并走 DIRECT |
| 出站 | DIRECT、REJECT、Shadowsocks AEAD、单 PSK 的 Shadowsocks 2022、Trojan、基础 TCP/TLS VLESS、AnyTLS、上游 HTTP CONNECT 和 SOCKS5 |
| DNS | hosts、Fake IP、按域名选上游、UDP、TCP、DoT、HTTP/1.1 DoH、系统解析 |
| 配置来源 | 本地 Clash YAML、HTTPS 订阅、Surge 文本。检查通过才 Apply。Surge 可以只导入节点和策略组，规则变成 `MATCH,REJECT` |
| 系统代理 | 用 `networksetup` 接管 HTTP、HTTPS 和 SOCKS。启用前把原设置写到 `~/Library/Application Support/Malachi/system-proxy-backup.json`。停止或退出时恢复 |

AnyTLS 复用最近归还的空闲 TLS 会话。一个会话同一时间只跑一条活动流。UDP 走 AnyTLS 的 UDP over TCP v2。测速在后台按间隔跑，不挡住转发。

故意不做，出现就报错，不会降级成直连：

TUN 整机劫持、透明代理、VMess、REALITY、Hysteria、TUIC、WireGuard、GeoSite、外部代理集合、插件、非 TCP 传输、`dialer-proxy`、`respect-rules: true`、Shadowsocks 2022 多用户 iPSK、`PROCESS-NAME`。`GEOIP,CN` 和 Surge 的 HTTPS `RULE-SET` 可以导入。`hijack-dns` 不会改系统路由，DNS 监听在 `127.0.0.1:1053`。订阅开头的 `#!MANAGED-CONFIG` 不会自动刷新。

## FFI 和链接

头文件在 `core/crates/malachi-ffi/include/malachi.h`。Swift 不经过 Objective-C 桥接头，用 `@_silgen_name` 直接对上这六个 C 符号。参数和返回值里的消息都是 `proto/malachi.proto` 的 Protobuf 字节，没有长度前缀。

```
malachi_abi_version() -> 2

malachi_open(path, len, &handle, &wakeup_fd) -> 状态码
malachi_submit(handle, bytes, len)           -> 状态码
malachi_poll(handle, &bytes, &len)           -> 0 空 / 1 一批
malachi_free(bytes, len)
malachi_close(handle)                        -> 状态码
```

| 状态码 | 含义 |
| --- | --- |
| 0 | Submit 已接受，或 Poll 已经排空 |
| 1 | Poll 带回一个完整的 `PollBatch` |
| -1 | 句柄无效 |
| -2 | 参数或 Protobuf 无效 |
| -3 | 这一次没有入队。排空后再用更大的 request_id 重试 |
| -4 | Swift 消息和原生库版本不一致 |
| -5 / -6 | 原生桥故障 |
| -7 | Close 已结束，系统代理仍待恢复 |
| -8 | request_id 为 0、重复或倒退 |
| -9 | 请求超过 Hello 给出的大小上限 |

Rust 用 prost 从同一份 proto 生成类型。Swift 用 SwiftProtobuf 1.43.0 生成 `app/Sources/Malachi/Generated/malachi.pb.swift`。两边只共享线格式，不共享内存布局。

`scripts/build-app.sh` 把它们链成一个可执行文件：

```
protoc + protoc-gen-swift
        |
        v
malachi.pb.swift
        |
        +------------------------------+
        |                              |
        v                              v
swiftc                           cargo rustc
  应用源码                         --crate-type staticlib
  SwiftProtobuf.o                      |
        |                              v
        |                    libmalachi_ffi.a
        |                    里面含 malachi-core
        |                              |
        +--------------+---------------+
                       |
                       v
              dist/Malachi.app/Contents/MacOS/Malachi
                       |
                       +-- -lmalachi_ffi
                       +-- SwiftProtobuf.o
                       +-- -liconv -lSystem -lc -lm
                       +-- SwiftUI AppKit Foundation
                       +-- Security CoreFoundation
                           SystemConfiguration CoreServices
```

`libmalachi_ffi.a` 是 Rust staticlib。应用代码和 SwiftProtobuf 运行库由 `swiftc` 编进来。Rust 需要的系统库由 `cargo rustc --print native-static-libs` 打印，脚本把那一行追加到链接命令。部署目标是 `arm64-apple-macosx14.0`。产物 ad-hoc 签名。

代理数据面停在内核里。跨过这条边界的只有控制命令、分页和监控事件。

## 代码在哪

| 路径 | 职责 |
| --- | --- |
| `app/Sources/Malachi` | 窗口、状态菜单、桥接和界面状态 |
| `app/Sources/Malachi/Generated` | 生成的 Swift Protobuf |
| `proto/malachi.proto` | v2 消息、分页和事件 |
| `third_party/swift-protobuf` | SwiftProtobuf 1.43.0，生成器和运行库是同一份 |
| `core/crates/malachi-ffi` | C ABI、命令调度、通知 FD |
| `core/crates/malachi-core` | 配置、路由、DNS、出站、系统代理 |
| `core/crates/malachi-testkit` | 自己起协议对端，再走本机代理和 FFI 验收 |
| `examples` | 直连示例、完整语法示例、Surge 语法示例 |

内核的协议细节、监听热切换和系统代理恢复记录见 [core/README.md](core/README.md)。

## 构建

需要 Apple Silicon、macOS 14+、Rust 1.100+、Swift 命令行工具和 `protoc`。

```bash
./scripts/build-app.sh
open dist/Malachi.app
./scripts/test.sh
```

只编内核和跑验收：

```bash
./scripts/build-core.sh
./scripts/test.sh
```

示例：

- `examples/config.yaml`：本机直连，可以马上启动
- `examples/config.full.yaml`：支持的节点和策略组写法
- `examples/config.surge.conf`：Surge 语法，占位地址和凭据
