# Malachi 架构与设计

本文描述 Malachi 0.3 的系统结构、控制面与数据面、配置生命周期，以及界面和内核之间的契约。实现以 `proto/malachi.proto`、`core/crates/malachi-ffi/include/malachi.h` 和 `core/crates/malachi-core` 为准。操作步骤见仓库根目录的 [README.md](../README.md)，内核行为摘要见 [core/README.md](../core/README.md)，界面接入步骤见 [SWIFT_UI_REQUIREMENTS.md](../SWIFT_UI_REQUIREMENTS.md)。

当前版本号是 `0.3.0`。C ABI 与 Protobuf 主版本都是 2。目标平台是 Apple Silicon、macOS 14 及以上。Linux 可以编译并跑内核、FFI 和协议回显，系统代理只在 macOS 上生效。

## 1. 要解决的问题

Malachi 是本机代理客户端，用来接替 Surge 和 Clash Verge 的日常用法：导入 Clash YAML 或 Surge 文本，在本机开 HTTP / SOCKS 端口，按规则选节点，并把 macOS 的系统代理指过来。

三个约束决定了结构：

1. 流量留在内核。窗口和菜单只看状态、发命令，不转发字节。
2. 界面和内核在同一个进程里。跨边界的只有一条 C ABI 和 Protobuf 字节，不另起 Mihomo 或独立守护进程。
3. 出站协议由本仓库实现。配置里出现未实现的字段时直接报错，保持当前正在跑的配置不变。

日常入口是屏幕右上角的状态菜单。主窗口用来看概况、策略、连接、规则、日志，以及导入配置和订阅。

## 2. 系统上下文

```text
其他 App
    |  HTTP / SOCKS，默认只到 127.0.0.1
    v
Malachi.app
    SwiftUI 窗口 + NSStatusItem
    串行桥接队列
    libmalachi_ffi.a
    malachi-core（Tokio + 一个 Engine）
    |
    +-- 直连目标
    +-- Shadowsocks / Trojan / VLESS / AnyTLS / 上游 HTTP / 上游 SOCKS
    +-- DNS 上游（UDP、TCP、DoT、HTTP/1.1 DoH、系统解析）
    |
    +-- macOS networksetup（仅在用户打开系统代理时）
```

同一进程里有两条互不混流的路径：

| 路径 | 谁发起 | 过不过界面 |
| --- | --- | --- |
| 数据面 | 本机其他 App 连到监听端口 | 不过。握手、选路、拨号、复制都在 Tokio 任务里 |
| 控制面 | Swift 提交 `ClientMessage` | 过。内核回 `Reply`、`Event` 和流量采样 |

## 3. 进程内结构

```text
Malachi.app
├─ SwiftUI
│    AppModel          主线程上的界面状态
│    StatusMenu        右上角菜单
│    MalachiBridge     串行队列，编解码 Protobuf
│
├─ C ABI               malachi_open / submit / poll / free / close
│
├─ malachi-ffi
│    Mailbox           应答、事件、流量、唤醒管道
│    commands          控制命令串行，检查/下载/测速放后台
│    wire              CoreEvent 编成 Protobuf
│
└─ malachi-core
     Engine            唯一控制者：配置代、监听、系统代理
     Runtime           编译后的节点、组、规则
     Listeners         TCP 与 DNS 套接字的预备和提交
     inbound           HTTP、SOCKS、混合端口
     rules / ruleset   匹配，以及规则集和 GEOIP,CN
     dns               解析、缓存、Fake IP
     outbound          各协议拨号
     probes            延迟采样和订阅下载
     monitor           连接、日志、累计流量
     system_proxy      networksetup 与恢复记录
```

`malachi_open` 建一个多线程 Tokio 运行时。工作线程数是本机并行度，夹在 2 和 8 之间，阻塞线程上限 16。线程名是 `malachi`。每个进程只允许一个打开的句柄。打开过程用 `Empty → Transition → Open` 三态，中途失败会把槽位放回空。

运行时上有两类任务：

- 命令任务从有界通道取 `ClientMessage` 并执行。
- 事件任务订阅 `Engine` 的广播，写进 Mailbox。

数据面任务由监听循环按连接派生，挂在当前这一次运行的 `RunScope` 上。停止时取消这个 scope，并等到相关任务退出。

## 4. 不变量

这些规则是后续改动要保住的行为。

1. **流量不过桥。** C ABI 上只有控制命令、分页目录和监控事件。
2. **一个 Engine，一把控制锁。** Apply、Start、Stop、切换模式、选择节点、改日志级别、开关系统代理都拿 `Engine` 的控制锁，按接受顺序做完一件再做下一件。
3. **接入时钉死配置代。** TCP `accept` 时克隆当时的 `Active`。这条连接之后的选路、拨号、DNS 都用这份快照。热重载之后，旧连接继续用旧配置，新连接才看到新配置。
4. **先绑定，再发布。** Apply 在替换路由之前先准备新的 TCP 和 DNS 套接字。绑定失败就丢掉新套接字，旧代号和旧端口留下。
5. **失败不降级成直连。** 规则未命中才走 DIRECT，并且记一条日志。出站失败只在声明的自动策略组里换成员。REJECT 结束这条连接。未实现的配置项让 Apply 失败。
6. **界面看到的代号必须还有效。** Apply、选择、切换模式、配置分页和测速带上 `if_generation`。对不上就返回冲突，不把过期选择写进新配置。
7. **句柄内版本只增不减。** `request_id` 必须非 0 且严格递增。`revision` 每次发布控制状态加一。`generation` 只在 Apply 成功时加一。事件 `sequence` 在句柄内递增，丢弃也占序号。
8. **系统代理可恢复。** 接管前把各网络服务的原设置写入数据目录。停止、关闭句柄，以及下次打开时，都会再尝试恢复。恢复失败保留备份，状态停在 `RESTORE_PENDING`。

## 5. 控制面

### 5.1 C ABI

头文件是 `core/crates/malachi-ffi/include/malachi.h`。Swift 通过 `CMalachi` 的 Clang module map 导入六个函数，编译器直接核对 C 头文件的声明。消息是 `proto/malachi.proto` 的 Protobuf 字节，没有长度前缀。Rust 用 prost 生成类型，Swift 用同一份 proto 和 SwiftProtobuf 1.43.0 生成 `app/Sources/Malachi/Generated/malachi.pb.swift`。两边只共享线格式。

| 函数 | 行为 |
| --- | --- |
| `malachi_abi_version` | 返回 2 |
| `malachi_open` | 解析数据目录，创建运行时、Engine、Mailbox，返回句柄和一根读 FD |
| `malachi_submit` | 同步检查版本、解码、尝试入队。返回 0 才表示接受。返回后 Swift 可以丢掉输入字节 |
| `malachi_poll` | 取走一批 `PollBatch`。返回 0 表示当前已空，返回 1 表示有一批 |
| `malachi_free` | 释放 poll 返回的缓冲区，每个指针和长度只用一次 |
| `malachi_close` | 取消命令和事件任务，调用 `Engine::stop`，关掉运行时，消费句柄 |

`data_dir` 长度为 0 时使用 `~/Library/Application Support/Malachi`。非 0 时必须是绝对 UTF-8 路径，不含 NUL，最长 4096 字节。

读 FD 来自管道的 `dup`。队列从空变成非空时，内核往写端写一个字节。Swift 用 `DispatchSource` 等它可读，然后循环 `malachi_poll` 直到返回空。Swift 不从这根 FD 读消息。队列被排空时，内核自己把管道里的字节读掉。关闭顺序是：提交 Stop 并收完应答，取消 DispatchSource，在取消处理里关掉 Swift 持有的读 FD，再调用 `malachi_close`。

同步返回码：

| 码 | 名称 | 含义 |
| --- | --- | --- |
| 0 | OK / EMPTY | Submit 已接受，或 Poll 已经排空 |
| 1 | BATCH | Poll 带回一个完整的 `PollBatch` |
| −1 | BAD_HANDLE | 未打开、已关闭，或句柄不对 |
| −2 | BAD_ARGUMENT | 参数或 Protobuf 无法解码 |
| −3 | BUSY | 这次没有入队。排空后再用更大的 `request_id` 重试 |
| −4 | BAD_VERSION | `protocol_major` 不是 2 |
| −5 | IO | 管道或运行时创建失败 |
| −6 | INTERNAL | 桥接代码 panic，已被接住 |
| −7 | RESTORE_PENDING | Close 已结束，系统代理仍待恢复 |
| −8 | BAD_REQUEST_ID | `request_id` 为 0、重复或倒退 |
| −9 | TOO_LARGE | 请求超过 Hello 给出的上限 |

入队上限是 16 条未完成命令。所有未完成请求的输入字节加上预留的应答空间超过 24 MiB 时也返回 BUSY。Inspect 和 FetchSubscription 按配置上限预留应答，其余命令预留 512 KiB。单条应答超过自己的预留时，内核改回一条“应答过大”的失败。

### 5.2 命令怎么执行

`ClientMessage` 带 `request_id`、`protocol_major`、可选的 `if_generation`，以及一个命令体。

```text
Swift 串行队列
  分配递增且非 0 的 request_id
  写入 protocol_major = 2
  需要时带上界面看到的 if_generation
        |
        v
malachi_submit
  解码，检查版本和 ID，try_send 进容量 16 的通道
        |
        v
命令任务
  if_generation 与当前代号不一致 → Conflict，不执行
  Hello / Apply / Start / Stop / SetMode / Select /
  CloseConnection / SetSystemProxy / GetState /
  SetLogLevel / GetPage / SetEvents
        在这条任务上按接受顺序做完
  Inspect / FetchSubscription / TestDelay
        最多 3 个后台任务，每个 150 秒
        |
        v
Mailbox.reply / event / traffic
  必要时写唤醒字节
        |
        v
malachi_poll → PollBatch
```

后台任务在入队时就钉住当时的 `generation`，应答里的代号是发起时的代号，不是完成时的代号。Swift 取消等待不会撤回已经接受的命令，应答仍要取走。

Hello 不改状态。它返回协议主版本、内核版本、请求大小上限、未完成命令上限、分页上限、批次条数上限、配置大小上限，以及当前系统是否支持系统代理。

`SetEvents` 提交一份完整的布尔开关：流量、连接、日志、延迟。控制状态和 `GroupsChanged` 不受开关影响，始终推送。缺省四项都开。

### 5.3 一次 poll 里有什么

`PollBatch` 包含：

- `replies`：按完成顺序排列的应答。
- `events`：连接、日志、延迟、状态、策略组变化。
- `traffic`：这一批里最新的一条流量采样。采样会合并，不占事件序号。
- `dropped_events`：上次非空 poll 之后，已知丢掉的事件数。

一批最多 64 条应答加事件，编码预算约 384 KiB。超出的留到下一次 poll。事件队列容量 256。满了就丢掉最旧的一条，并把 `dropped_events` 加一，序号照样递增，所以界面能发现缺口。广播通道容量 512。事件任务跟不上时，把滞后的条数记进 `dropped_events`，同样把序号跳过。

### 5.4 应答与失败

`Reply` 带回 `request_id` 和 `generation`。成功体是 Hello、State、InspectResult、Page、ProbeResult、FetchResult 或空 Ack。失败体是 `Failure`，带稳定的 `code` 和给人读的 `message`。配置错误可以附带诊断。系统代理失败时，`Failure.state` 带上当时的状态，因为 Stop 可能已经关掉监听，只是恢复没成功。

| Failure.code | 何时出现 |
| --- | --- |
| INVALID_ARGUMENT | 命令缺字段、模式或级别无法识别 |
| CONFIG_INVALID | YAML、Surge 或语义检查失败 |
| FAILED_PRECONDITION | 还没加载配置、没有监听端口、系统代理要求先启动 |
| BIND_FAILED | 新端口绑不上 |
| NOT_FOUND | 连接、节点或组不存在 |
| CONFLICT | `if_generation` 与当前代号不一致 |
| NETWORK | 订阅、测速或拨号失败，或后台任务超时 |
| BUSY | 后台任务已有 3 个 |
| UNSUPPORTED | 例如在非 macOS 上打开系统代理 |
| SYSTEM_PROXY | `networksetup` 或恢复失败 |
| INTERNAL | 命令任务 panic |
| TOO_LARGE | 应答超过预留 |

## 6. 状态模型

界面不缓存“自己以为的运行状态”。它合并内核推上来的 `State`，缺页时再按游标去拉。

### 6.1 两个版本号

| 字段 | 何时变化 | 界面怎么用 |
| --- | --- | --- |
| `revision` | 每次 `publish` 加一。模式、选择、启停、系统代理、日志级别、Apply 都会发布 | 只采纳更大的 revision。相同 revision 可以用来补流量 |
| `generation` | 仅 Apply 成功时加一，从 1 起。没有配置时是 0 | 写操作和配置分页带上看到的值。0 表示“还没有配置”，必须显式传递 |

`configured_listen` 是配置里的监听。`active_listen` 只在正在运行时等于它，停止后为空。端口 0 表示这个角色关掉。`has_config` 在 generation 非 0 时为真。

`State` 还带：是否在运行、出站模式、配置名、系统代理状态、累计流量和速率、日志级别、警告条数。

### 6.2 分页

`GetPage` 的 `limit` 为 0 时按 32，上限 64。

| Section | 游标 | 说明 |
| --- | --- | --- |
| PROXIES、GROUPS、RULES、WARNINGS | `offset`，返回 `next_offset` | 带配置代号。节点按配置顺序 |
| MEMBERS | 同上，并带 `group` | 成员按配置顺序。个数看 `GroupView.member_count` |
| CONNECTIONS | 降序 ID，`before_id` | 省略表示第一页。可只要活动连接 |
| LOGS | 降序 ID，`before_id` | 内核保留最近 1000 条 |

继续游标缺席表示没有下一页。连接和日志会滚动，旧页按 ID 去重后并进当前列表。

### 6.3 事件合并

| 事件 | 合并规则 |
| --- | --- |
| State | 用更新的 `revision`。同 revision 只补流量 |
| Connection | 允许来自较早的配置代。同一条连接取较大的 `ConnectionView.revision`，上传和下载各自取较大值 |
| Log | 按 ID 去重 |
| Delay | 按 `generation + 节点名` 合并，同代同名取较大的 `sample_id`。`delay_ms` 缺席时看 `error` 区分“没测过”和“失败”。0 毫秒是有效延迟 |
| GroupsChanged | 刷新当前代的策略组。url-test 在容差内保住原胜者时不发这个事件 |
| Traffic | 累计字节自打开句柄起只增。速率以较大的 `rate_sample_id` 为准 |

`sequence` 不连续，或 `dropped_events` 不为 0 时，界面把监控标成待同步：读 `GetState`，再按当前页面重取连接、日志、延迟和组。同步期间继续收事件和应答，待应答表留着。

## 7. 配置生命周期

配置文本有两条来源，最后都变成内核能编译的 Clash YAML 子集。

```text
本地文件或 HTTPS 订阅
        |
        v
Inspect
  认格式，编译，收集诊断
  不碰正在跑的配置
        |
        +-- 不能应用：把路径、行号、等级给界面
        |
        v
Apply(yaml, profile_name, ListenOverride)
  解析 → 下载并展开规则集 → 语义检查 → 编译 Runtime
  若已在运行：先绑定新地址
  若系统代理开着：按新端口更新 networksetup
  成功后 generation + 1，换上新路由和 DNS
  撤掉不再需要的旧监听，重启这一代的测速
        |
        v
Start
  还没在跑时绑定并接受连接
  已经在跑时是空操作，返回当前状态
```

Inspect 和 Apply 分开。订阅下载也只返回正文和格式，不自动替换正在跑的配置。完整导入合法的 HTTPS 托管头后，用户可启用当前配置的周期更新。Swift 每 30 秒检查是否到期。下载和检查都绑定配置名、代号与来源，丢弃过期应答。自动更新要求托管头与来源保持一致，出现新的 CONFIG_WARNING 时转为提示。失败后至少等 5 分钟再试。strict=true 仅手动更新。

### 7.1 格式

`ProfileFormat` 可以是 AUTO、Clash YAML 或 Surge。AUTO 看文本形态。Surge 在 Inspect 里转成 YAML：

- 严格模式保留识别出的节点、策略组和规则。样例规模是 58 个 AnyTLS 节点、1 个直连别名、22 个手动组、33 条 RULE-SET、1 条 GEOIP 和 1 条 FINAL。
- `surge_nodes_only` 只保留节点、组和直连引用，规则收成一条 `MATCH,REJECT`。界面在应用前说明这一点。
- 转换结果放在 `InspectResult.yaml`。Apply 使用这份 YAML，不再使用原始 Surge 文本。

诊断最多 256 条，带等级、代码、路径和可选行号。检查通过才允许 Apply。

### 7.2 编译

解析上限 8 MiB。语义上限：节点 4096、策略组 512、规则 32768、组成员引用 32768、组嵌套 16 层。名字 1 到 256 字节，不能含控制字符。`DIRECT`、`REJECT`、`GLOBAL` 是保留字，不能当节点名。

根上出现非空且不认识的字段，解析失败。空值可以忽略。`external-ui` 一类纯界面字段记警告后跳过。节点上的未知字段同样失败，包括插件、`dialer-proxy`、非 TCP 传输。`dns.respect-rules: true` 失败，因为打开它会让 DNS 改走出站策略，当前实现不会把它改成直连。

编译产物是 `Runtime`：按名字索引的叶节点、有序的策略组、规则、已展开的规则集、监听地址、DNS 计划和认证表。同名热重载优先使用当前手选项。切换或重启时从磁盘恢复，已失效成员会被排除。同名配置声明的默认模式未变时，保留当前模式。自动组的胜者重新测。

配置里既没有监听字段、调用方也没覆盖端口时，补一个混合端口 7890。端口 0 表示禁用。三个代理端口不能重复，也不能和 DNS 的 TCP 端口在同一绑定上冲突。

`ListenOverride` 的每个字段都是可选的。缺席表示沿用 YAML。`allow_lan = false` 是显式覆盖，不是“没写”。

### 7.3 热重载

正在运行时，Apply 的顺序是：

1. 在控制锁内解析、拉取规则集、编译。
2. `Listeners::stage` 只绑定当前还没有的地址。任一绑定失败，函数返回 `BIND_FAILED`，旧监听不动。
3. 系统代理若已开启，按新的 `Runtime` 计算 HTTP 和 SOCKS 目标并写回系统。这一步失败也不替换 `Active`。
4. `generation` 加一，`ArcSwap` 换上新的 `Active`。此后新 `accept` 读到新配置。
5. `commit` 撤掉不在新地址表里的监听，为新套接字启动接受循环，然后等待被撤掉的循环退出。
6. 取消上一代测速，为 url-test 和 fallback 启动新的周期任务。

同一地址上，HTTP、SOCKS 和混合的角色可以换。接受循环每次取当前 `Active`，再按地址查找角色，所以换角色不需要先把端口让出来。从回环切到同端口的通配地址时，系统可能拒绝两份绑定同时存在。这种情况下先停止，再 Apply，再启动。

已经 `accept` 的 TCP 拿着旧的 `Active`。它不受新规则影响，直到自己结束。停止会取消整个 `RunScope`，活动连接和监听一起退出，并清掉 AnyTLS 空闲会话。

### 7.4 谁保存什么

| 数据 | 谁写 | 位置 |
| --- | --- | --- |
| 已应用的 YAML、当前配置名 | Swift | `Application Support/Malachi/profiles`，以及 UserDefaults 里的 `activeProfile` |
| User-Agent、启动后是否自动开始 | Swift | UserDefaults |
| 托管订阅 URL、可选的自动更新记录 | Swift | YAML 首行与 `profiles/.managed` 中的私有文件。手工粘贴的 URL 不单独写入偏好设置 |
| 手动组选择 | 内核 | `selections/<配置名的 SHA-256>.json` |
| 规则集缓存、GEOIP CN 列表 | 内核，Apply 时 | `数据目录/rules` |
| 系统代理恢复记录 | 内核，接管时 | `数据目录/system-proxy-backup.json` |

手选记录仅包含组名和成员名，按配置名隔离。空配置名不持久化。存储失败时当前选择仍在本次运行中生效，并写入警告。

## 8. 数据面

### 8.1 监听

`RunScope` 带着取消令牌、任务跟踪器、1024 个连接许可和 512 个 UDP 流许可。许可拿不到就丢掉这次接入，避免把进程堆满。

每个 TCP 监听循环：

1. `accept`。
2. 读当前 `Active`。来源 IP 不在允许范围内就关闭。
3. 地址等于 DNS 监听时交给 DNS 的 TCP 服务。
4. 否则按当前 Runtime 的角色交给 HTTP、SOCKS 或混合处理，并把这份 `Active` 放进 `Client`。

来源检查：未开 `allow-lan` 时只接受回环。开了以后，若配置了 `lan-allowed-ips`，来源必须落在这些网段里。允许局域网、又没有认证、也没有来源网段时，Apply 记一条警告，仍然应用。

DNS UDP 单独一个套接字，同时最多 64 个查询任务。

### 8.2 入站

混合端口先 `peek` 第一个字节，10 秒超时。第一个字节是 `5` 则按 SOCKS5，否则按 HTTP。

HTTP 用 Hyper 的 HTTP/1，关闭 keep-alive，头读取超时 10 秒，缓冲 32 KiB。因此一条入站连接上的绝对形式请求只处理一次。支持：

- `CONNECT`，用于 HTTPS。成功后升级成双向字节流。
- 带绝对 URL 的 HTTP 请求。内核自己连目标，去掉逐跳头，转发请求体和响应。

配置了 `authentication` 时，HTTP 要求 `Proxy-Authorization` 基本认证，SOCKS5 要求用户名密码。系统代理接管要求监听本身不带认证，否则无法代用户填凭据。

SOCKS5 支持 TCP CONNECT 和 UDP ASSOCIATE。UDP 中继绑在与入站连接对应的地址上。每个关联按目标地址维持一条出站流，最多 16 条。单条流的发送队列长度 8，关联回包队列长度 16。载荷大于 65507 字节的数据报丢掉。流闲置 60 秒关闭。慢消费者把队列撑满时，新包被丢掉，关联本身还在。

### 8.3 一条 TCP 连接

```text
入站握手得到目标
        |
        v
目标是 Fake IP → 换回域名；未知的池内地址拒绝
端口必须大于 0
        |
        v
按模式选策略          rule    按规则顺序，未命中则 DIRECT
                      global  GLOBAL
                      direct  DIRECT
        |
        v
把策略展开成最多 8 条叶节点链
        |
        v
记下连接：规则、策略、叶节点、链、配置代号
逐条拨号。REJECT 的链没有远端，转发结束
全部失败则这条连接失败，不改走 DIRECT
        |
        v
双向复制，半关闭保留
写向目标的字节计上传，写向客户端的字节计下载
```

整次建连上限 20 秒。只有一条候选时，单次拨号给 15 秒。有多条候选时，每次给 4 秒，让自动组能换成员。用户或 Stop 取消时立即停止拨号。

复制使用 16 KiB 缓冲。连接守卫在任务结束时从取消表删掉自己，并让监控把连接标成结束。`CloseConnection` 只是触发这条连接的取消令牌。Ack 表示信号已发出，界面用关闭事件或分页结果确认它真的结束了。

### 8.4 拨号

启用 `use-local-host-item-for-proxy` 时，先按 Host 别名与静态 IP 改写叶节点的拨号地址，保留原始 TLS 名称。别名链最多 8 层，拒绝循环。其余节点域名使用系统解析器。解析结果最多取 32 个地址，实际拨号最多排 16 个。多个地址时每 250 毫秒再发起一个，谁先连上用谁。直连目标则走 `DnsEngine`：先 hosts，再缓存，再按策略选上游。

DIRECT 的 TCP 走这条 DNS。DIRECT 的 UDP 解析出一个地址后 `connect` 上去。HTTP 上游只承载 TCP，方法是 `CONNECT`。SOCKS 上游可以带用户名密码，UDP 使用 UDP ASSOCIATE。

## 9. 选路

### 9.1 模式

| 模式 | 策略名 | 规则 |
| --- | --- | --- |
| rule | 第一条命中规则的目标 | 全部不命中则 DIRECT，并记日志 |
| global | GLOBAL | 不看规则表 |
| direct | DIRECT | 不看规则表 |

缺省时编译器补一个名为 GLOBAL 的手动组，成员是全部声明节点再加 DIRECT。配置里已经有 GLOBAL 就用配置的。GLOBAL 只在全局模式有意义，菜单也只在全局模式展示它。

`SetMode` 不重新编译。它替换 `Active` 里的模式字段并发布状态。下一条新连接看到新模式，旧连接的策略已经钉死。

### 9.2 策略组

组可以嵌套，编译期检查引用存在，并拒绝循环和超过 16 层。展开时最多产出 8 条不同叶节点的链，内部步数上限 4096，防止病态配置拖住建连。

| 类型 | 选择 | 失败时 |
| --- | --- | --- |
| select | 菜单里勾的成员。只能选本组列出的名字 | 不自动换。拨号失败就失败 |
| url-test | 本组测速胜者。新结果比当前胜者至少快过 `tolerance` 毫秒才替换 | 胜者之后按配置顺序试其余成员 |
| fallback | 按配置顺序，第一个测速成功的成员 | 同样按顺序试其余成员 |
| load-balance | `round-robin` 轮询，或按目标主机名做 Rendezvous 哈希 | 只试中选的那一条，不把组里其他成员当成热备 |

DIRECT 只有被规则或成员列表明确写出来时才会被拨。它不会在失败后被偷偷补上。UDP 展开时跳过 `disable-udp` 的组，也跳过没有开 UDP 的叶节点。HTTP 叶节点没有 UDP。

url-test 和 fallback 的 `lazy` 为真时，要等这个组第一次被选路用到，才开始周期测速。`interval` 的数字单位是秒，`timeout` 的数字单位是毫秒，`tolerance` 的单位是毫秒。测速 URL 支持 HTTP 和 HTTPS。

load-balance 的一致性哈希是 Blake3，输入是主机名、一个 0 字节和成员名。这是本内核自己的 Rendezvous 结果，不保证和其他客户端落到同一成员。

### 9.3 规则

规则按配置顺序匹配，命中即停。种类：

| 种类 | 匹配对象 |
| --- | --- |
| DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / DOMAIN-REGEX / DOMAIN-WILDCARD | 目标域名。比较前去掉末尾点并转小写 |
| IP-CIDR / IP-CIDR6 | 目标 IP。域名目标在没有 `no-resolve` 时先解析 |
| SRC-IP-CIDR | 来源 IP |
| DST-PORT / SRC-PORT / IN-PORT | 目标端口、来源端口、入站端口。端口可以写成集合 |
| NETWORK | `tcp` 或 `udp` |
| USER-AGENT | HTTP 请求带上的 User-Agent |
| QUIC | UDP 且目标端口 443 |
| GEOIP | 只接受 `CN`。可带 `no-resolve` |
| RULE-SET | 引用已展开的规则集名字 |
| MATCH | 兜底 |

`no-resolve` 可用于 IP-CIDR、IP-CIDR6、GEOIP 和规则集。该标记禁止当前规则主动查询 DNS，仍可使用前序规则已经取得的地址。一次选路最多发起一次目标地址解析。普通 YAML 默认在解析失败时继续。Surge 默认中止该连接，显式 `FINAL,策略,dns-failed` 才会直接使用最终策略。

每个规则集只有一个策略，内部精确域名和后缀分别存入哈希表，按点分标签查后缀。IPv4 和 IPv6 各自合并重叠区间后做二分查找。正则、通配符、端口、网络等谓词保留逐条匹配。规则集以 Arc 共享，顶层依旧按声明顺序决策。

规则集在 Apply 时检查缓存，独立 HTTPS 请求最多并发 6 个，整个资源装载阶段最多 90 秒。新鲜缓存直接复用。过期有合格缓存时给直连更新 4 秒，无缓存时给 12 秒。失败后优先使用已校验缓存并提示。无缓存的失败项尝试配置中的前三个节点，仍然无法取得有效资源就取消本次更新。取消准备不会发布新配置。单个文件先解析再原子替换，缓存更新以单个文件为单位。

上限为 512 个来源、每份 4 MiB、每行 8 KiB、合计 25 万条子规则。空内容、HTML、无可用规则和已知规则语法错误都会导致该资源校验失败。部分未知子规则按跳过数量给出警告。`DOMAIN-SET` 中以点开头的项按后缀匹配，其余按完整域名匹配。

GEOIP,CN 的地址表来自固定的三份 HTTPS 列表，同样缓存在 `rules`。

`proxy-bypass` 和 Surge 里对应的绕过项变成直连规则，并写入系统代理的绕过域名列表。`hijack-dns` 不改系统路由。需要 Fake IP 或按策略解析的程序，自己把 DNS 指到配置的监听地址，默认是 `127.0.0.1:1053`。

## 10. DNS

DNS 默认关闭。打开后同时提供 TCP 和 UDP，地址来自配置，默认 `127.0.0.1:1053`。非回环监听要求 `allow-lan: true`。

上游写法：

| 写法 | 行为 |
| --- | --- |
| `system` | 系统 A/AAAA 解析 |
| `ip` 或 `host:port` | UDP 53 |
| `udp://` | UDP，默认端口 53 |
| `tcp://` | TCP，默认端口 53 |
| `tls://` | DNS over TLS，默认端口 853 |
| `https://` | HTTP/1.1 DNS over HTTPS |

`default-nameserver` 只允许 `system`，或 IP 字面量的 UDP/TCP。它用来解析上游主机名，避免解析 DNS 服务器时再去问这台服务器。

查询选择：

1. `nameserver-policy` 按域名模式匹配。命中则只用这一组上游，不用普通 fallback。
2. 未命中则用 `nameserver`，失败再试 `fallback`。
3. NXDOMAIN 是有效答复，不触发 fallback。
4. 单台上游 2.2 秒，整次查询 7 秒。并发查询许可 64，拿不到就失败。

同一代中并发请求相同域名和记录类型时共享进行中的查询，不跨配置复用。正向缓存最多 4096 条，TTL 封顶 300 秒。`hosts` 优先于上游，也优先于 Fake IP。

增强模式：

- `redir-host`：按上面的路径返回真实地址。
- `fake-ip`：对未命中过滤器的 A 查询，从配置的 IPv4 池分配地址，默认 `198.18.0.1/16`，应答 TTL 30 秒。AAAA、HTTPS、SVCB 在 Fake IP 模式下回空答案。

Fake IP 登记表属于进程，不属于某一代配置。同一个地址在这次打开里不会改派给另一个域名。池子用尽返回失败。连接进入时，池内地址换回域名。池内但从未分配、或已经不属于任何一代池子的地址被拒绝，避免把保留地址直接拨出去。只有把流量的 DNS 指到这个监听端口，应用才会拿到 Fake IP。内核自己解析节点服务器时不用这张表。

## 11. 出站协议

每个叶节点在编译时变成 `Leaf`。密码和密钥留在进程内存里，不出现在分页视图中。分页只给名字、类型、服务器、端口、是否支持 UDP，以及测速结果。

TLS 默认校验服务器证书和名称，信任 Web PKI 根证书。节点可以写 `skip-cert-verify: true`，检查结果会提示受影响的节点数。SNI 缺省时，服务器是域名就用这个域名。ALPN 按节点配置传递。

| 协议 | TCP | UDP | 约束 |
| --- | --- | --- | --- |
| DIRECT | 系统路由，经 DnsEngine | 解析后直接 `connect` | 必须被规则或成员明确选中 |
| REJECT | 建连成功但没有远端，复制立即结束 | 这条流失败 | 不改写到其他节点 |
| Shadowsocks AEAD | 一条 TCP，按块密封 | 每个数据报单独密封 | `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305` |
| Shadowsocks 2022 | 同上，单 PSK | 带时间窗的包 | `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`。密码里出现 `:` 视为多用户 iPSK，配置失败 |
| Trojan | TLS 上的密码哈希和 SOCKS 风格地址，命令 `0x01` | 命令 `0x03`，一条 TLS 上复用数据报 | TLS 必开 |
| VLESS | 版本 0、UUID、附加头长度 0、命令 `0x01` | 命令 `0x02`，UDP over TCP | `flow` 必须为空，`encryption` 只接受空或 `none`，传输只接受 `tcp` 或 `raw`。TLS 可选。响应头可以推迟到有下行数据 |
| AnyTLS | 复用空闲 TLS 会话上的一条流 | 魔法主机 `sp.v2.udp-over-tcp.arpa` 的 UDP over TCP v2 | TLS 必开。一个会话同时只有一条活动流 |
| HTTP | 向上游发 `CONNECT` | 没有 | 可带基本认证和 TLS |
| SOCKS5 | 用户名密码或无认证的 CONNECT | UDP ASSOCIATE | 可带 TLS |

AnyTLS 会话池优先取最近归还的空闲会话。复用失败且错误属于网络时，丢掉这个会话并新建。写队列有上限。`idle-session-check-interval` 和 `idle-session-timeout` 默认 30 秒，检查间隔最短按 5 秒。`min-idle-session` 是清理时保留的空闲会话数，最大 16。停止时关闭空闲会话。活动流随连接取消结束。

Shadowsocks 的流加密使用 HKDF 从主密钥和盐导出子密钥。2022 的 UDP 校验时间戳，超出窗口的包拒绝。实现细节在 `outbound/shadowsocks.rs`，测试用 testkit 自带的对端回显，不依赖外部服务器。

## 12. 测速

测速不占用转发许可，走单独的信号量，全局同时 12 个探测。按空出的并发名额继续调度，按原顺序收集结果。手动 `TestDelay` 也走这个信号量，并且可以分页：`offset` 和 `limit` 切成员列表，应答带 `next_offset`。

目标可以是节点名、组名，或空字符串。空字符串表示全部声明节点。未显式传 URL 时优先使用组内测试地址或全局 `proxy-test-url`，默认超时 5 秒，允许范围 100 到 30000 毫秒。探测对目标做一次真实拨号，再发 HTTP GET。HTTPS URL 会在拨号之后再做一层证书校验的 TLS。状态码可按组的 `expected-status` 过滤。

采样记在这一代的 `Probes` 里，`sample_id` 在代内递增，并通过事件推到界面。Apply 换代之后，旧采样不再属于当前代。手动测速的应答代号是发起时钉住的代号，界面只在当前代展示。

url-test 在全部成功样本里取延迟最小的。fallback 取配置顺序里第一个成功的。当前胜者仍成功，且没有慢过新胜者加容差时，url-test 保持原胜者，不发 `GroupsChanged`。

## 13. 系统代理

仅 macOS 实现。其他平台的状态是 `UNSUPPORTED`，打开请求返回不支持。

开启前要求代理已经在运行，并且监听没有认证。HTTP 和 HTTPS 指向混合端口，没有混合端口时指向 HTTP 端口。SOCKS 指向混合端口，没有时指向 SOCKS 端口。两个角色可以只存在一个。绑定地址是通配地址时，写进系统的主机用本机回环地址。

接管流程：

1. 列出启用的网络服务。
2. 读出每个服务的 Web、Secure Web、SOCKS 三项，以及绕过域名。
3. 把这份记录写到 `system-proxy-backup.json`。写入用临时文件和当前进程权限，避免写到一半。
4. 已有 PAC、自动代理发现，或系统代理自己带认证时，拒绝接管。
5. 调用 `networksetup` 写主机、端口和绕过列表。

运行中 Apply 换端口时，先完成新绑定，再更新系统里的端口。Stop 和 `malachi_close` 都调用恢复。恢复把备份写回去。失败则留下文件，状态变为 `RESTORE_PENDING`，界面可以再调用 `SetSystemProxy(false)` 重试。下次 `Engine::new` 也会再试一次恢复。

旧版备份只记了端口字符串。读取时两种形状都能还原。

## 14. 监控

`Monitor` 是连接、日志和计数的唯一表。

- 连接 ID 在句柄内递增。活动连接放在有序表里。结束后保留最近 400 条，供历史分页。
- 每条连接有自己的上传、下载计数，同时加到全局计数。速率由每秒一次的 tick 用全局差值算出来，并带递增的 `rate_sample_id`。
- 日志保留最近 1000 条。级别从低到高是 debug、info、warning、error、silent。Apply 会把级别设成配置里的值，之后 `SetLogLevel` 可以盖住它，直到下一次 Apply。
- 单条日志和错误文本有长度上限，避免一页 Protobuf 被一条记录撑破。

广播用 `tokio::sync::broadcast`。Mailbox 是唯一的订阅者。落后时不阻塞转发，只报告丢了多少条。

## 15. SwiftUI

界面代码在 `app/Sources/Malachi`。`MalachiApp` 持有一个 `AppModel`。`AppDelegate` 在进程退出时同步跑完桥的关闭流程。

`MalachiBridge` 的全部 ABI 调用发生在标签为 `app.malachi.bridge` 的串行队列上。解码后的批次切回主线程，交给 `AppModel`。主线程不调用 `malachi_submit`。

主窗口页面是概况、策略、连接、规则、日志、配置、设置。内容区用不透明的系统底色。侧栏和工具栏用系统玻璃，卡片不把桌面透出来。

策略页左侧选择组，右侧显示完整选择路径、成员过滤、排序和测速。单次成员切换仅更新组摘要。成员和节点跨页缓存到本次配置代结束。连接和日志以 100 毫秒为窗口合并发布。

状态菜单按需生成成员子菜单。菜单栏只在运行状态或流量变化时刷新。常用操作如下。

1. 盾牌、实时速率、配置名称和系统代理开关。
2. 出站模式：规则、全局、直接连接。
3. 启动或停止。
4. 手动组在前，自动组在后。组名在左，当前节点在右。GLOBAL 只在全局模式出现。
5. 手动组可以测速再勾选。自动组只能重新测速。
6. 延迟颜色：300 毫秒以内绿色，更慢橙色，失败红色。
7. 已保存配置、打开配置文件夹、重新加载。
8. 连接、复制终端代理命令。
9. 允许局域网、日志级别。
10. 打开主窗口、退出。

导入文件先 Inspect。诊断展示等级、路径和行号。用户确认后才 Apply。Clash YAML 提交原文。Surge 提交 Inspect 返回的 YAML。严格检查失败时，可以另一次 Inspect 把 `surge_nodes_only` 设为真。订阅是 `FetchSubscription` 再走同一条 Inspect。Apply 成功之后，界面才把这份文本写成已保存配置。

错误上报、调试输出和日志窗口只记状态和分类。订阅 URL 和配置里的凭据不写进这些渠道。

`Apply` 负责换配置，`Start` 负责开始监听。已经在跑时 Apply 就是热重载。成功与否以对应 `Reply` 为准。

## 16. 安全边界

| 边界 | 设计 |
| --- | --- |
| 进程 | 没有第二个网络进程。崩溃时两边一起退出。打开时用备份把系统代理恢复回去 |
| 默认监听 | 回环。局域网是显式开关，并建议配合认证或来源网段 |
| 凭据 | 留在内核内存和用户自己的配置文件里。节点分页不含密码。日志文本会被截断，订阅错误不回显 URL 凭据 |
| TLS | 默认验证。跳过验证必须写在节点上，检查阶段给出计数 |
| 配置信任 | 未知字段失败，避免“忽略某个安全开关”变成直连或弱传输 |
| FFI | 一个句柄、严格递增的请求号、有界队列、有界应答。panic 转成 INTERNAL，不穿过 ABI |
| 系统代理 | 先落备份再改系统。PAC、自动发现和带认证的现有代理不被覆盖 |

这不是沙箱。已经连上监听端口的本机程序可以让内核向外拨号。允许局域网时，这个能力扩大到被放行的来源地址。

## 17. 容量

| 项目 | 值 |
| --- | --- |
| 配置文本 | 8 MiB |
| 节点 / 组 / 规则 | 4096 / 512 / 32768 |
| 组嵌套 / 一次选路的叶尝试 | 16 层 / 8 条 |
| 规则集单文件 / 展开总数 | 4 MiB / 250000 条 |
| 未完成控制命令 | 16 |
| 后台任务 | 3 个，每个 150 秒 |
| 同时入站连接 / UDP 流 | 1024 / 512 |
| 每个 SOCKS UDP 关联的目标流 | 16 |
| TCP 建连 / 入站握手 | 20 秒 / 10 秒 |
| DNS 查询 / 单上游 / 并发 | 7 秒 / 2.2 秒 / 64 |
| DNS 缓存 / Fake IP 映射 | 4096 / 65534 |
| 测速并发 | 12 |
| 日志 / 已结束连接 | 1000 / 400 |
| 事件队列 / 广播 | 256 / 512 |
| 一批 poll | 64 条，约 384 KiB |

这些数字写在代码常量里。Hello 把请求、分页和批次上限告诉界面，界面不要另假设一套。

## 18. 构建与验收

需要 Apple Silicon、macOS 14 或更新、Rust 1.100 或更新、Swift 6.2 或更新和 macOS SDK。常规构建使用已生成的 Swift 文件。仅 `--regenerate` 需要本机 `protoc`。部署目标是 `arm64-apple-macosx14.0`。产物 ad-hoc 签名。

```text
可选的 protoc + protoc-gen-swift → malachi.pb.swift
cargo rustc --crate-type staticlib → libmalachi_ffi.a
swiftc 应用源码 + SwiftProtobuf + libmalachi_ffi.a
        → dist/Malachi.app
```

`scripts/build-app.sh` 做上面整条链路。`scripts/build-core.sh` 只编静态库。原生系统库参数来自 `cargo rustc --print native-static-libs`。

`malachi-testkit` 自己起协议对端，再经本机代理和 FFI 验收。覆盖 SOCKS TCP/UDP、HTTP CONNECT、绝对 URL、AnyTLS 复用、八路并发双向回显和 UoT、Shadowsocks、Trojan、VLESS、坏配置保留旧配置、热重载保留已有 TCP、绑定失败回滚、同端口切换协议、FFI 启停和监控、DNS 监听，以及 HTTP 上游在 CONNECT 之后留下的首包。带一个文件参数时，testkit 只检查那份配置并打印节点、组和诊断计数。

系统代理的开启、换端口和恢复要在 Apple Silicon 的 macOS 上看。Linux 上的对应状态是不支持。

依赖版本由 `core/Cargo.lock` 固定。数据面用到的主要组件是 Tokio、rustls、Hyper、Hickory Proto 和 prost。

## 19. 代码地图

| 路径 | 职责 |
| --- | --- |
| `proto/malachi.proto` | v2 消息、分页、事件、失败码 |
| `core/crates/malachi-ffi/src/lib.rs` | 六个 C 符号和句柄生命周期 |
| `core/crates/malachi-ffi/src/mailbox.rs` | 入队预算、批次、唤醒管道 |
| `core/crates/malachi-ffi/src/commands.rs` | 命令分发、后台任务、`if_generation` |
| `core/crates/malachi-ffi/src/wire.rs` | 内核快照与 Protobuf 的转换 |
| `core/crates/malachi-core/src/engine.rs` | 配置代、建连、UDP 关联、启停 |
| `core/crates/malachi-core/src/listeners.rs` | 绑定、提交、接受循环 |
| `core/crates/malachi-core/src/runtime.rs` | 编译、选路、拨号 |
| `core/crates/malachi-core/src/config.rs` | YAML 子集和语义检查 |
| `core/crates/malachi-core/src/profile.rs` | 格式识别和 Surge 转换 |
| `core/crates/malachi-core/src/rules.rs` | 单条规则匹配 |
| `core/crates/malachi-core/src/rule_index.rs` | 规则集域名和 CIDR 索引 |
| `core/crates/malachi-core/src/ruleset.rs` | 规则集与 GEOIP,CN 的下载和缓存 |
| `core/crates/malachi-core/src/dns.rs` | 上游、缓存、Fake IP |
| `core/crates/malachi-core/src/outbound/` | 各协议和共享的 UDP over TCP |
| `core/crates/malachi-core/src/system_proxy.rs` | macOS 网络服务代理 |
| `core/crates/malachi-core/src/monitor.rs` | 连接、日志、流量 |
| `app/Sources/Malachi/Bridge.swift` | 串行队列和 ABI |
| `app/Sources/Malachi/Model.swift` | 版本合并、分页、导入 |
| `app/Sources/Malachi/PoliciesView.swift` | 组、出口路径与测速 |
| `app/Sources/Malachi/ProfileStore.swift` | 私有配置文件与更新计划 |
| `app/Sources/Malachi/StatusMenu.swift` | 右上角菜单 |
| `core/crates/malachi-testkit` | 本地对端和 FFI 验收 |
| `examples/` | 直连示例、完整语法、Surge 语法 |

## 20. 当前版本之外

下面这些能力一旦出现在配置里就会报错，或者根本没有入口。后续要加的话，先改这份边界，再改解析和拨号，避免半支持的字段被静默忽略。

- TUN、透明代理，以及按进程名选路。
- VMess、REALITY、Hysteria、TUIC、WireGuard。
- GeoSite、外部代理集合、插件、`dialer-proxy`。
- 非 TCP 的节点传输，以及 VLESS flow。
- Shadowsocks 2022 多用户 iPSK。
- `dns.respect-rules: true`。
- 除 `CN` 以外的 GEOIP。
- 托管配置过期后按 strict 强制停用。
- 把 DNS 劫持写进系统路由表。

`GEOIP,CN` 和 Surge 的 HTTPS `RULE-SET` 属于当前版本，在 Apply 时下载并参与匹配。
