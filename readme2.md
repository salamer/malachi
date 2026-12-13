# 0.2 实现了什么，0.3 又实现了什么

对照的是最近两次提交。`016a600`（2026-12-12）只加入 `docs/architecture.md`，代码停在 **0.2.0**。`04d5554`（2026-12-13）改了 44 个文件，版本升到 **0.3.0**，当前 `main` 就是这次提交。

两版共用同一条进程结构：SwiftUI 和 Rust 内核在一个进程里，C ABI 与 Protobuf 主版本都是 2。0.3 没有另起协议，也没有把 0.2 的数据面推倒。它改的是配置怎么记住、规则集怎么查、Surge 里几类字段怎么生效，以及界面怎么跟这些状态对齐。

## 0.2 实现了什么

0.2 已经是一个可以日常导入配置的本机代理。它能读 Clash YAML 和 Surge 文本，在本机打开 HTTP / SOCKS 端口，按规则选节点，并把 macOS 的系统代理指过来。出站协议由本仓库实现，不调用 Mihomo。

能做的事：

- 入站：HTTP CONNECT、一条连接上的一次绝对形式 HTTP/1、SOCKS5 TCP 和 UDP ASSOCIATE。可要求认证。默认只听回环，`allow-lan` 可以再限来源网段。没有端口时用混合端口 `127.0.0.1:7890`。
- 出站：DIRECT、REJECT、Shadowsocks AEAD、单 PSK 的 Shadowsocks 2022、Trojan、基础 TCP/TLS VLESS、AnyTLS、上游 HTTP CONNECT、上游 SOCKS5。
- 策略：`select`、`url-test`、`fallback`、`load-balance`。组可嵌套，编译期拒绝循环和超过 16 层。
- 规则：域名、CIDR、端口、网络、User-Agent、QUIC、`GEOIP,CN`、HTTPS `RULE-SET`、`MATCH`。未命中记日志并走 DIRECT。
- DNS：UDP、TCP、DoT、HTTP/1.1 DoH、系统解析、静态 hosts、Fake IP。默认监听 `127.0.0.1:1053`，不改系统路由。
- 界面：概况、策略、连接、规则、日志、配置、设置，加右上角菜单。导入先检查，确认后才应用。

0.2 把两件事留在进程内存里。手动组的选择只在同一次打开、同名配置再次 Apply 时沿用，重启后回到成员列表的第一项。`#!MANAGED-CONFIG` 能被认出来，但不会按间隔自己去拉新配置。

### 0.2 怎么做的

流量和控制面分开。其他 App 连到监听端口之后，握手、选路、拨号、复制都在 Tokio 任务里完成。Swift 只提交命令、分页目录和监控事件。

```text
其他 App ──HTTP/SOCKS──▶ Listeners
                              │ accept 时克隆当时的 Active
                              ▼
                         Runtime 选路、拨号
                              │
SwiftUI ──Protobuf──▶ C ABI ──▶ 命令任务 ──▶ Engine（一把控制锁）
                         ▲
                         └── Mailbox：应答、事件、流量、唤醒 FD
```

Swift 用 `@_silgen_name` 直接对 `malachi_open`、`submit`、`poll`、`free`、`close` 六个符号。消息是没有长度前缀的 Protobuf。`malachi_open` 建一个 Tokio 运行时，工作线程数夹在 2 和 8 之间，每个进程只允许一个句柄。命令从容量 16 的通道里按到达顺序执行。Inspect、下载订阅、测速最多放 3 个后台任务。

配置换代按这个顺序：

1. 界面先 `Inspect`。这一步只编译并收集诊断，不碰正在跑的配置。Surge 在这里转成 YAML，之后 Apply 用的是转换结果。
2. Apply 拿 `Engine` 的控制锁，解析 YAML，再 `ruleset::hydrate` 下载并展开规则集。
3. 正在运行时，先把新的 TCP 和 DNS 套接字绑上。任一绑定失败就丢掉新套接字，旧代号和旧端口留下。
4. 成功后 `generation` 加一，用 `ArcSwap` 换上新的 `Active`。此后新的 `accept` 读到新配置，已经接上的连接继续用旧快照。
5. 再撤掉不再需要的旧监听，并重启这一代的周期测速。

选路在 `runtime::choose` 里按顶层规则顺序走。一条规则的 `decide` 对自己负责；遇到 `RULE-SET` 时，取出该集合的 `Vec<Rule>`，再逐条调用同一个 `decide`。域名、CIDR、端口都在这条线性扫描里比较。一次选路最多主动解析一次目标地址，结果复用给后面的 IP 规则。策略展开最多产出 8 条叶节点。url-test 和 fallback 失败后按组内顺序试其余成员，load-balance 只试中选的那一条。

规则集在 Apply 时拉取，不在每条连接上现拉。`hydrate` 为每个来源 `tokio::spawn` 一个任务，信号量限制 6 个并发。缓存文件的修改时间还在 `interval` 内就直接读。过期则直连下载，最多两次，单文件 4 MiB。直连失败且有旧缓存时用旧缓存并记警告；没有缓存时，用配置里前三个节点各试一次。展开后的规则放进 `HashMap<String, Vec<Rule>>`，上限 25 万条。缓存用 `fs::write` 直接覆盖。GEOIP,CN 同样缓存在数据目录的 `rules/`，来源是固定的三份 HTTPS 列表。

手动选择存在组上的 `Mutex<String>`。Apply 发现当前内存里的配置名相同，就把这些字符串收成一张表交给 `Runtime::compile`；成员还在新配置里才保留，否则用列表第一项。`select` 只改这把锁并发布状态，不写磁盘。`set_mode` 替换 `Active` 里的模式字段，下一次 Apply 又改回 YAML 声明的模式。

Surge 转换按段处理。`[Proxy]`、`[Proxy Group]`、`[Rule]`、`[Host]`、`[General]` 收成一份 Clash YAML。`[Host]` 里的 IP 进静态 hosts，域名进 `host-aliases`。`use-local-host-item-for-proxy=true` 时，编译叶节点会顺着别名改写拨号主机名，最多 8 步；遇到循环就停在当前名字上，检查仍然通过。`proxy-test-url` 在 0.2 的转换里被读到后丢掉，测速仍用内核默认地址。`FINAL` 转成 `MATCH`，没有单独的 DNS 失败策略：解析失败时按普通 YAML 的方式继续看下一条规则。

DNS 每次查询先看 hosts，再看本代缓存，再问上游。同一时刻的重复查询各自发出。节点服务器域名走系统解析，避免被 Fake IP 或按域名分流的 DNS 缠住。

系统代理只在 macOS 上调用 `networksetup`。接管前把各网络服务的 Web、Secure Web、SOCKS 和绕过域名写入 `system-proxy-backup.json`。已有 PAC、自动发现或带认证的系统代理会拒绝接管。停止、关闭句柄、下次打开都会再试恢复。

界面状态放在主线程的 `AppModel`。桥接队列标签是 `app.malachi.bridge`，ABI 调用都在这条队列上，解码后的批次切回主线程。策略页和配置页都写在 `Views.swift` 里。订阅地址存在 UserDefaults 的 `subscriptionURL`。下载订阅只把正文交回界面，由用户再走一次 Inspect 和 Apply。

## 0.3 又实现了什么

0.3 让同一份配置在重启后还能恢复手动选择，并允许用户打开托管配置的周期更新。规则集从「展开成规则再逐条比」改成按集合建索引。Surge 的 DNS 失败、测试地址和 Host 别名按配置原文生效。策略页和配置存储从主界面文件里拆出去。

### 托管更新：界面记账，内核仍只下载

完整导入合法的 HTTPS 托管头之后，用户可以打开自动更新。`strict=true` 只保留手动「检查更新」。

做法在 Swift，不在内核里加定时器。

1. `ProfileStore` 只解析配置首行。地址必须是 HTTPS，不能带用户名、密码或 fragment。`interval` 缺省 86400 秒，短于 60 秒时按 60 秒记。
2. 用户打开开关时，把来源 URL 和成功时间写到 `profiles/.managed/<配置名>`，权限 0600。关掉开关就删掉这个文件。手工粘贴的订阅地址不再写入偏好设置；启动时清掉 0.2 留下的 `subscriptionURL`。
3. `AppModel` 起一个循环，每 30 秒调用 `refreshIfDue`。到期才提交 `FetchSubscription`。提交前把下一次尝试推后 5 分钟，所以失败不会在下一个 30 秒里立刻重试。
4. 提交时钉住 `RefreshContext`：配置名、当时的 `generation`、托管头、是否自动。应答回来时三者有一个对不上就丢掉。
5. 自动路径还要求正文仍能通过检查、格式仍是 Surge、托管头与发起时一致，并且没有新的 `CONFIG_WARNING`。满足才把转换后的 YAML 交给原来的 Apply。否则留下正在跑的配置，并提示手动检查。

内核的下载函数仍只返回正文和格式。替换正在跑的配置还是 Apply。

### 手动选择：同名用内存，换进程用磁盘

同一次运行里，同名配置再次 Apply 仍优先用内存中的手选，这一点和 0.2 一样。配置名对不上，或者进程重启之后，`Engine::load_selections` 去读 `selections/<配置名 SHA-256>.json`。文件里只有组名和成员名。空配置名不读写。成员已经不在新配置里就丢掉。

`select` 成功后把当前全部分组的选择写回这个文件。写入走 `storage::replace`：同目录建 `0600` 的临时文件，`sync` 之后 `rename`。写到一半或取消时，旧文件还在。存储失败只记警告，这次运行里的选择仍然有效。

模式也改了。0.2 每次 Apply 都改回 YAML 里的默认模式。0.3 先比较新旧 `config_mode`，声明的默认模式没变就留下用户当前的模式；默认模式变了才采用新值。

### 规则集：一个集合一个索引，装载失败不换代

0.2 把规则集展开成 `Vec<Rule>`，选路时逐条调用 `decide`。0.3 在装载结束时为每个集合调用 `RuleIndex::build`，运行时表变成 `HashMap<String, Arc<RuleIndex>>`。顶层规则仍按声明顺序，命中即停。集合内部因为共用一个策略，可以打乱谓词的检查顺序：

- 完整域名放进 `HashSet`，一次查找。
- 后缀放进另一个 `HashSet`。查询时从完整主机名开始，每次去掉最左边一段标签再查。
- IPv4 和 IPv6 先合并重叠区间，再二分查找。
- 正则、通配符、端口、网络类型仍留在 `other` 里逐条比。

`DOMAIN-SET` 在解析时分流：以点开头的项建成后缀规则，其余建成完整域名规则，随后进同一个索引。`no-resolve` 可以写在规则集上。它禁止这个集合主动要求 DNS，已经解析到的地址仍可用来比 CIDR。

装载过程也不再 `spawn` 独立任务。`hydrate` 用 `buffer_unordered(6)` 挂在 Apply 的 future 上，外层再套 90 秒超时。取消 Apply 时，这些请求跟着 future 结束，不会在换代之后继续写缓存。新鲜缓存直接用。过期但还能校验的缓存，直连更新给 4 秒；没有缓存时给 12 秒。失败后优先用已校验缓存。没有缓存的项仍试配置里前三个节点。单个文件先解析，确认不是空内容、HTML、已知语法错误，再经 `storage::replace` 原子替换。部分无法识别的子规则按条数告警。任一必需资源最终拿不到，`hydrate` 返回错误，`Active` 不换。

Apply 本身增加了 `apply_cancellable`。资源下载阶段可以被取消；一旦进入绑定监听和系统代理，这次提交会做完再决定是否恢复。取消发生在发布之前时，旧配置继续服务。

验收记录里的微基准只计查找：33 份规则集、每份 2000 条。索引在中部命中、末尾命中和全部未命中时比 0.2 的逐条扫描快两个数量级。第一条就命中时，建索引的查找多大约 18 纳秒。

### Surge 字段：DNS 失败、测试地址、别名循环

转换仍先产出 YAML，再走原来的 Apply。0.3 改了三个被 0.2 丢掉或放宽的字段。

`FINAL` 转成 `MATCH` 时带上 `dns-failure`。Surge 默认写成 `reject`。选路在 `runtime::choose` 里只解析一次；解析失败时看这个字段：

| 值 | 来源 | 行为 |
| --- | --- | --- |
| `continue` | 普通 YAML 的缺省 | 跳过这条规则，看下一条 |
| `reject` | Surge 的缺省 | 中止这条连接 |
| `final` | Surge 写了 `FINAL,策略,dns-failed` | 直接采用最后一条 `MATCH` 的策略 |

完整导入要求 `FINAL` 在末尾。重复的 `FINAL` 让 Inspect 失败。

`proxy-test-url` 写入生成的 YAML。手动测速没有单独传 URL 时，探测先用组里的 `url`，再用这个全局地址。测速仍是全局 12 路，完成一路补下一路，结果按原来的成员顺序返回。

Host 别名仍在编译叶节点时改写拨号地址。0.3 的 `rewrite_proxy_host` 在发现循环或超过 8 层时返回错误，整份配置不能应用。TLS 的 SNI 用改写前的原始域名，证书名称不跟着别名变成 IP。0.2 在循环处停住并继续编译，SNI 用的是改写之后的那个字符串。

同一代 DNS 增加了进行中的查询表。键是域名加记录类型，值是 `Weak<Lookup>`。后来的查询升级到同一个 `Arc` 上等待，取消领头的那次之后，其他等待者可以接手。这张表属于这一代的 `DnsEngine`，换代后不复用。正向缓存仍是最多 4096 条、TTL 封顶 300 秒。

加密 DNS 和普通 DNS 同时出现时，普通地址只放进 `default-nameserver`，用来解析上游主机名；加密地址放进 `nameserver`，负责普通查询。两种写法的先后顺序得到同一份 YAML。

### 界面：策略页、菜单和 C 头文件

策略页拆到 `PoliciesView`。左边按组名过滤，右边显示从该组展开的完整路径，并按配置顺序、延迟或名称排成员。单节点、本组、全部测速都走原来的 `TestDelay`。切换一个成员后只刷新组摘要；成员页和节点页缓存在这一代 `generation` 里，换代清空。连接和日志先在 100 毫秒窗口里合并，再发布到主线程。

状态菜单改为需要展开时才建成员子菜单。菜单栏在运行状态或流量变化时重画。第一项放盾牌、实时速率、配置名和系统代理开关。

Swift 改为导入 `CMalachi` 的 module map。六个 C 函数的声明以 `malachi.h` 为准，编译器在编译 Swift 时核对，不再用 `@_silgen_name` 手写签名。

配置目录 `profiles/` 是 0700，新保存的 YAML 是 0600。Surge 保存转换后的 YAML；完整导入时把原来的托管头加回首行。「只导入节点和策略组」仍把规则收成 `MATCH,REJECT`，并去掉这份副本的托管更新记录。

### 0.3 怎么验证

`docs/verification.md` 记录的是 Linux x86_64 上的结果，基础版本标成 `016a600`，没有使用真实订阅或远程规则正文。

内核新增 `acceptance.rs`：用本地缓存回放规则集和 GEOIP、断言 DNS 失败只在写了 `dns-failed` 时走最终策略、别名循环不能通过检查、选择按配置名隔离并可在新 `Engine` 里读回、手动测速打到配置里的 URL、取消更新不增加 `generation`。Swift 用真实的 `AppModel`、`Bridge`、SwiftProtobuf 和静态库跑 `ControlSmoke`，Linux 上只把 SwiftUI 的观察和绑定换成空类型。规则索引的对照基准是 `./scripts/bench-rules.sh`，它先让索引和逐条实现对比命中结果，再计时。

窗口、菜单、签名、真实订阅，以及系统代理的启用、换端口和恢复，这份记录要求在 Apple Silicon 的 macOS 上再看一遍。

## 两版都会拒绝的配置

这些字段在 0.2 和 0.3 里都会让 Apply 失败，或者没有入口：TUN 和透明代理、按进程名选路、VMess、REALITY、Hysteria、TUIC、WireGuard、GeoSite、外部代理集合、插件、`dialer-proxy`、非 TCP 传输、VLESS flow、Shadowsocks 2022 多用户 iPSK、`dns.respect-rules: true`、除 `CN` 以外的 GEOIP。DNS 劫持不写入系统路由表。

0.3 仍然不会在托管配置过期后按 `strict` 停用当前配置。`strict=true` 只是不创建自动更新记录。
