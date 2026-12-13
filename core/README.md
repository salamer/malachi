# Malachi 0.3

面向 Apple Silicon 和 macOS 14+ 的代理客户端内核。SwiftUI 与 Rust 位于同一进程。Swift 通过 C ABI 提交 Protobuf 命令，Rust 运行 Tokio 和一个 Engine，负责配置、监听、选路、出站、DNS 与系统代理。出站协议由 Malachi 实现。

## 构建与验收

macOS 需要 Xcode Command Line Tools 和 Rust 1.100 或更新版本。Rust 构建使用随依赖提供的 protoc。生成 Swift 消息类型时使用本机 protoc 和与 SwiftProtobuf 运行库同版本的 protoc-gen-swift。

    rustup target add aarch64-apple-darwin
    ./scripts/build-core.sh
    ./scripts/test.sh

静态库输出到 `core/target/aarch64-apple-darwin/release/libmalachi_ffi.a`。构建脚本输出原生链接参数。C 头文件和 Clang module map 在 `core/crates/malachi-ffi/include/`。Swift 集成和迁移步骤见 [SWIFT_UI_REQUIREMENTS.md](../SWIFT_UI_REQUIREMENTS.md)。

Linux 可以运行内核、原生 FFI 和协议回显测试。测试使用本地服务端。开启、切换和恢复 macOS 系统代理需要在 Apple Silicon 上验收。

    ./scripts/test.sh "/path/to/provider.conf"

可选参数将本地配置交给 testkit 检查，输出节点、组和诊断计数。

## 数据面与控制面

- `Engine` 串行处理控制状态。应用配置先完成解析与编译，再暂存新 TCP 和 DNS 套接字。监听准备成功后发布同一代路由及 DNS，随后撤销旧监听。同地址上 HTTP、SOCKS 和混合协议的角色可以热切换。
- TCP 和 SOCKS UDP 关联在接入时固定配置代号。前一代的连接继续转发。停止会取消连接和监听，等待相关任务退出，然后恢复本次接管的系统代理。
- TCP 用 Tokio 的带半关闭双向复制，统计写入转发流的字节。入站有握手超时，拨号有总超时，使用多地址时分批发起连接。SOCKS UDP 按关联与目标建立流，闲置流和慢消费者受到有界队列限制。
- 每条连接报告规则目标、实际叶节点和策略路径。规则未命中时记录日志并使用 DIRECT。出站失败只在声明的自动策略组内尝试候选项，REJECT 终止当前连接。DIRECT 作为候选项时必须由配置明确列出。
- HTTP 入站支持 CONNECT 和绝对形式的 HTTP/1 请求。后者每条入站连接接受一次请求，独立选路，处理请求体与代理逐跳头。HTTPS 站点通过 CONNECT 访问。
- AnyTLS 先取最近归还的空闲会话。单个会话同一时间承载一条活动流，写队列有上限。`min-idle-session` 设定清理时保留的空闲会话数。UDP 使用 AnyTLS UoT v2。 [AnyTLS 协议](https://github.com/anytls/anytls-go/blob/main/docs/protocol.md)
- 手动和后台测速共享 12 个并发名额，完成一项就补下一项，按原始顺序返回结果。`url-test` 使用本组探测结果和容差，`fallback` 优先选择按配置顺序健康的成员。`load-balance` 支持轮询和基于目标主机名的一致性分配。内核使用 Rendezvous 哈希，跨客户端的具体分配结果可以不同。

## 配置

| 项目 | 支持范围 |
| --- | --- |
| 监听 | `port`、`socks-port`、`mixed-port`、`allow-lan`、`bind-address`、`lan-allowed-ips`、`authentication`。默认回环地址。YAML 与覆盖参数均未指定端口时使用混合端口 7890。端口 `0` 表示禁用。 |
| 模式 | `rule`、`global`、`direct`。缺省时生成 GLOBAL 手动组，包含声明的节点和 DIRECT。同名热重载保留当前模式，声明的默认模式变更时采用新值。手选成员按配置名保存并在重启时校验恢复。 |
| 策略组 | `select`、`url-test`、`fallback`、`load-balance`。组可嵌套，配置会验证引用和循环。测速 URL 支持 HTTP 与 HTTPS。`interval` 的数字单位为秒，`timeout` 的数字单位为毫秒，`tolerance` 单位为毫秒。 |
| 规则 | `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`DOMAIN-WILDCARD`、`IP-CIDR`、`IP-CIDR6`、`SRC-IP-CIDR`、`DST-PORT`、`SRC-PORT`、`IN-PORT`、`NETWORK`、`MATCH`、`QUIC`、`USER-AGENT`、`GEOIP,CN`、HTTPS `RULE-SET` 及 `DOMAIN-SET`。目标 IP 规则、`GEOIP` 和规则集支持 `no-resolve`。规则集在应用配置时下载，缓存在数据目录的 `rules` 下。 |
| 出站 | DIRECT、REJECT、Shadowsocks AEAD 和单 PSK 的 Shadowsocks 2022、Trojan、基础 TCP/TLS VLESS、AnyTLS、上游 HTTP CONNECT 和 SOCKS5。HTTP 上游仅承载 TCP。 |
| DNS | 可开启 TCP/UDP 本机监听。支持静态 hosts、Fake IP、域名过滤、按域名选上游、UDP、TCP、DoT、HTTP/1.1 DoH、系统 A/AAAA 解析。配置了专用域名上游时仅用该列表。普通 fallback 用于上游失败，NXDOMAIN 是有效答复。节点服务端域名默认走系统解析。 |
| TLS | 默认验证服务器证书和名称，使用 Web PKI 根证书。节点可以显式配置 `skip-cert-verify`，检查结果会提示受影响节点数。 |

Fake IP 只由打开的 DNS 监听产生。映射在进程内跨配置代保留，同一个地址在该进程内不会被分配给另一个域名。地址池耗尽返回失败，未知的 Fake IP 会被拒绝。应用需要使用此 DNS 端口才能消费 Fake IP。系统代理开关负责网络服务的 HTTP、HTTPS 和 SOCKS 代理设置。

本期配置边界包括 TUN 整机劫持、透明代理、VMess、REALITY、Hysteria、TUIC、WireGuard、GeoSite、外部代理集合、插件、非 TCP 的节点传输、`dialer-proxy`、`respect-rules: true`、Shadowsocks 2022 多用户 iPSK，以及 `PROCESS-NAME`。`GEOIP,CN` 和 Surge 的 HTTPS `RULE-SET` 会在应用时下载并参与匹配。`hijack-dns` 不改系统路由，DNS 监听在 `127.0.0.1:1053`。`skip-proxy` 与 `tun-excluded-routes` 变成直连规则，并写入系统代理绕过列表。活跃的未支持字段会报错，界面图标等字段可省略。

### Surge 转换

Surge 节点支持 `anytls`、`ss`、`trojan`、`http`、`https`、`socks5`、`socks5-tls` 和 `direct` 别名。策略组支持手动、自动测速、故障切换及负载均衡。自动测速和故障切换可指定 `url` 与 `interval`，自动测速可设置 `tolerance`。未支持的组参数会带行号报错。

生成的 YAML 将 `FINAL` 转换为 `MATCH`，并设置 `dns-failure`。Surge 默认值为 `reject`，写明 `dns-failed` 时使用 `final`，普通 YAML 缺省采用 `continue`。远程规则集以一个策略为单位建立域名与 IP 索引，保持顶层规则顺序。

### 实际配置回放

本次验收用的外部配置严格检查识别出 **58 个 AnyTLS 节点、1 个直连别名、22 个手动组、33 条 RULE-SET、1 条 GEOIP 和 1 条 FINAL**。严格模式保留这些规则。`RULE-SET` 在应用配置时按 HTTPS 地址下载，失败且没有缓存时不会替换正在运行的配置。只导入节点与策略组的选项可保留节点、组及直连引用，规则初始化为 `MATCH,REJECT`。转换是预览操作，导入之后还要调用 Apply。Swift 在完整导入 HTTPS 托管头后提供手动更新，也可以按当前配置选择启用自动更新。

`examples/config.yaml` 是本机直连演示。`examples/config.full.yaml` 和 `examples/config.surge.conf` 是使用占位地址与凭据的语法示例。

### macOS 系统代理

启用前将各启用的网络服务的原设置写入 `~/Library/Application Support/Malachi/system-proxy-backup.json`。已经启用时，监听变化先完成绑定，再更新系统代理端口。HTTP/HTTPS 只指向 HTTP 或混合监听，SOCKS 只指向 SOCKS 或混合监听。已有 PAC、自动代理发现或带认证的系统代理，接管会返回错误。恢复失败会保留备份及 `RESTORE_PENDING` 状态。下次打开会重试。网络服务与文件需要当前用户有对应权限。

从回环地址切换到与之冲突的通配地址且沿用同端口时，系统可能拒绝同时绑定。可停止后应用该配置再启动。

## 代码地图

| 路径 | 职责 |
| --- | --- |
| `../proto/malachi.proto` | v2 消息、请求前置条件、分页和事件 |
| `crates/malachi-ffi` | C ABI、命令调度、通知 FD 和批次 |
| `crates/malachi-core/src/engine.rs` 与 `listeners.rs` | 生命周期、配置代、TCP 与 UDP 接入 |
| `crates/malachi-core/src/profile.rs` 与 `config.rs` | 配置预检、Surge 转换和 YAML 子集 |
| `crates/malachi-core/src/runtime.rs` 与 `rules.rs` | 策略计划、具体叶节点与拨号 |
| `crates/malachi-core/src/rule_index.rs` 与 `geoip.rs` | 规则集索引、区间归并、线性参考测试 |
| `crates/malachi-core/src/ruleset.rs` 与 `storage.rs` | 资源下载、校验、缓存回退与原子替换 |
| `crates/malachi-core/src/dns.rs` | DNS 线协议、上游选择、缓存和 Fake IP |
| `crates/malachi-core/src/outbound/` | 各协议及共享的 UDP 流封装 |
| `crates/malachi-core/src/system_proxy.rs` | macOS 网络服务代理和恢复记录 |
| `crates/malachi-testkit` | 独立本地协议对端及 FFI 验收 |

`Cargo.lock` 固定了 Tokio 1.54.1、rustls 0.23.48、prost 0.14.6、Hickory Proto 0.26.4、Hyper 1.13.1 和其他实际解析版本。高频通知只携带流量或单项更新，配置目录与历史按页获取。

复现步骤和验收数据见 [0.3.0 验收记录](../docs/verification.md)。
