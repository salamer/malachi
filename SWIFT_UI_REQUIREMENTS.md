# Malachi SwiftUI 接入需求

适用平台为 Apple Silicon 和 macOS 14+。在现有 SwiftUI 工程内更新原生桥、配置导入、窗口和菜单栏状态。实现以本包的 `proto/malachi.proto` 与 `core/crates/malachi-ffi/include/malachi.h` 为准。目标是让实际监听和界面状态在启停、导入、热重载、过载与系统代理恢复时一致。

## 1. 构建与桥接

1. 在构建脚本调用 `./scripts/build-core.sh`，链接 `libmalachi_ffi.a` 和脚本报告的原生库。在 Xcode 或 SwiftPM 中导入 `CMalachi`。保留 macOS 部署目标 14.0 与 arm64。
2. 使用 SwiftProtobuf 为 `proto/malachi.proto` 生成 Swift 类型，运行库和生成器采用同一个 SwiftProtobuf 版本。新枚举值按 SwiftProtobuf 的未知值处理。 [SwiftProtobuf](https://github.com/apple/swift-protobuf)
3. 启动时校验 `malachi_abi_version() == 2`，在桥接串行队列调用 `malachi_open`，然后通过 `Hello` 核对 `protocol_major == 2` 并读取限制。迁移原有 v1 消息和旧 C 符号的调用点。
4. `data_dir` 是非 NUL 结尾的绝对 UTF-8 路径，传入字节数。长度 0 采用默认 Application Support 目录。`malachi_open` 返回 `UInt64` 句柄和一个 Rust 为调用方复制的读 FD。每进程允许一个打开的句柄。

    protoc --proto_path=proto --swift_out=app/Sources/Malachi/Generated proto/malachi.proto

## 2. 并发、通知与内存

- 在独立串行桥接队列调用 ABI 并编解码 Protobuf。合并监控更新后交给 `@MainActor`。`open` 和 `close` 可执行系统恢复，始终留在桥接队列。
- `malachi_submit(handle, ptr, len)` 同步校验版本、解码并尝试入队。调用结束后 Swift 可以释放输入。在同一队列生成严格递增且非零的 `request_id`，并在提交前建好待应答表。每个请求都设置 `protocol_major = 2`。立即返回码为 0 才代表接受。
- 使用 `DispatchSource.makeReadSource` 监听读 FD。收到可读通知后在同一队列循环调用 `malachi_poll`，直到返回 `MALACHI_EMPTY`。FD 是可读信号，消息通过 poll 交付。Rust 在队列清空时消耗信号，Swift 对 FD 的操作限于创建 source 和关闭自己的副本。
- `MALACHI_BATCH` 返回一个完整的 `PollBatch`。用 `Data(bytes:count:)` 或可验证生命周期的等价方式解码。每个返回缓冲区均用同一指针和长度调用一次 `malachi_free`，包括 Protobuf 解码失败。无长度前缀。大应答可以单独出现在一个批次。
- 将 `replies` 逐条按 ID 兑现。控制命令和分页按接受顺序执行。Inspect、Fetch 和 TestDelay 在后台执行，可以较晚完成。Swift 取消等待时，已接受的命令仍可能执行，随后仍需消耗该应答。
- 使用 `events` 合并更新。`traffic` 是批次中最新的流量采样。默认开启连接、流量、日志和测速事件。`SetEvents` 发送完整布尔开关，控制状态及策略组变更始终推送。可按页面可见性订阅高频事件。
- 关闭时提交 `Stop` 并接收结果，取消并等待 DispatchSource 的取消处理关闭读 FD，再调用 `malachi_close`。Close 会再尝试恢复并消费句柄。清除旧句柄的请求及缓存。重开后重新握手，使用新句柄和新 ID 序列。

| 同步返回码 | Swift 处理 |
| --- | --- |
| `OK/EMPTY` 0 | Submit 已接受，Poll 当前已排空。 |
| `BATCH` 1 | 解码返回缓冲区并释放。 |
| `BAD_HANDLE` −1 | 内核未打开、已关闭或句柄失效。结束对应的待应答。 |
| `BAD_ARGUMENT` −2 | 调用参数或原始 Protobuf 无效。 |
| `BUSY` −3 | 该提交未入队。排空应答，之后有界重试。提交过更大的 ID 后为重试分配新 ID。 |
| `BAD_VERSION` −4 | 显示原生库与 Swift 消息版本不匹配。 |
| `IO` −5、`INTERNAL` −6 | 显示原生桥故障。 |
| `RESTORE_PENDING` −7 | Close 已结束，显示系统代理待恢复。 |
| `BAD_REQUEST_ID` −8 | 修正 ID 生成或重复发送。 |
| `TOO_LARGE` −9 | 请求超过 Hello 返回的大小上限。 |

## 3. 状态合并与丢失恢复

- `State.revision` 为本句柄内的控制状态版本。应用比当前版本新的 State，或使用相同版本补充流量。`State.generation` 仅在 Apply 成功时递增。`configured_listen` 与 `active_listen` 分别用于展示配置及当前监听。关闭时清除这些版本。
- 给 `Apply`、`Select`、`SetMode`、配置相关的 `GetPage` 和 `TestDelay` 带上界面看到的 `if_generation`。需要“尚未有配置”时显式传 0。冲突后读取最新状态并重新渲染。用户发出的写操作是否重试由它对应的界面语义决定。
- `sequence` 是本句柄内的事件序号。遇到 `dropped_events > 0` 或非连续序号时，将监控列表标为待同步，合并重复同步请求。读 `GetState`，随后按界面需要重取活跃连接、日志、节点延迟与组状态。同步期间继续接受事件和应答。保留待应答表。
- 配置代号改变时刷新节点、组和规则。SetMode、SetSystemProxy 等只更新相应状态。组选择或收到 `GroupsChanged` 时刷新当前代的组状态。日志按 ID 去重。连接事件允许来自较早配置，因为热重载保留已建立的连接。对同一连接应用较大的 `ConnectionView.revision`，上传与下载累计值各取较大值。
- 测速事件按 `generation + name` 合并，同代同名采用较大的 `sample_id`，并与 `ProxyView.delay_sample_id` 对齐。手动测速应答属于发起时的配置代号，只在当前代展示。`delay_ms` 缺席时查看 `error` 区分未测和失败。0 毫秒是有效值。
- `Traffic` 的总字节自打开句柄累计。同会话取较大的累计值，速率以较大的 `rate_sample_id` 对应值为准。批次采样不占事件序号。

### 分页约定

| Section | 参数与更新 |
| --- | --- |
| PROXIES、GROUPS、RULES、WARNINGS | 首次 `offset=0`，后续使用返回的 `next_offset`。带配置代号。 |
| MEMBERS | 额外传 `group`。通过 GroupView.member_count 显示成员数，成员按配置顺序显示。 |
| CONNECTIONS | 按连接 ID 降序。首次省略 `before_id`，后续传 `next_before_id`。可设 `active_only`。连接实时字节由可见页刷新，连接事件反映建立、重选和关闭。 |
| LOGS | 同样使用降序 ID 光标。日志保留最近 1000 条。 |

`limit=0` 使用 32，上限 64。继续游标字段缺席表示没有下一页。分页窗口会随连接状态与日志滚动变化。以 ID 去重，首屏刷新用新游标，旧页响应按当前列表条件合并。

## 4. 界面职责

| 界面 | 实现 |
| --- | --- |
| 菜单栏 | 显示运行、停止或应用中的状态。启动与停止调用 Start/Stop。模式项映射三种 Mode。运行状态与系统代理开关由 State 驱动。 |
| 配置导入 | 使用 Inspect。文件内容以 UTF-8 读入，优先用 AUTO。展示诊断等级、路径与行号。成功检查后 Apply。Clash YAML 使用输入文本，转换的 Surge 使用 InspectResult.yaml。 |
| 订阅 | 由 FetchSubscription 下载 HTTPS，返回内容和格式后走 Inspect。手动刷新先预览。自动更新需明确开启，并核对代号、来源、托管参数和诊断，Apply 成功后才写文件。订阅 URL 与配置可含凭据，错误上报、调试输出和日志窗口只记录状态及分类。 |
| Surge 转换 | 严格检查失败时展示原因。提供明确的「只导入节点和策略组」入口，二次 Inspect 使用 `surge_nodes_only=true`。应用前展示省略项及默认 `MATCH,REJECT`。保留让用户编辑规则或手动切换模式的入口。 |
| 端口与局域网 | 使用 ListenOverride 的 optional 字段表达覆盖。缺席沿用 YAML，端口 0 禁用，`allow_lan=false` 是显式覆盖。UI 展示 configured 与 active 的值。绑定失败保留此前配置与监听，显示失败地址。 |
| 策略与测速 | 读取 GROUPS 和 MEMBERS。选择命令只对手动组生效。Apply 和 Select 后刷新受影响组。TestDelay 支持节点名、组名、空目标（全部声明节点），可分页执行。 |
| 连接 | 显示 network、destination、policy、leaf、chain、字节数和时长。CloseConnection 的 Ack 表示已发取消信号，关闭事件或页面结果确认结束。 |
| 日志 | 支持级别调整、首屏和历史分页。保留错误代码与用户可读消息。 |
| 系统代理 | 根据 `system_proxy_supported` 决定可用性。请求开启前代理须运行。Close 或 Stop 报告待恢复时展示恢复入口，调用 `SetSystemProxy(false)` 重试。 |

`Apply` 负责提交配置，`Start` 负责开启监听。运行中 Apply 会热重载。成功提示以对应 `Reply` 为准。Swift 持久化配置文本、订阅和界面偏好，可在重启后按用户设置重新 Apply 并 Start。内核按配置名保存手动组的选择，在系统代理接管时写恢复记录。

## 5. 验收

运行 `./scripts/test-controls.sh` 可以验证真实的 Swift 控制层与 C ABI。Linux 只替代界面观察与绑定类型。macOS 窗口、菜单、网络服务和签名仍需在 Mac 上验收。详见 [验收记录](docs/verification.md)。

1. 本机 arm64 build 能生成静态库和 Swift 消息，窗口启动后握手成功。连续启动、停止、重开时 FD 与待应答表可回收。
2. 导入直连例子。可从 HTTP CONNECT、绝对 URL 和 SOCKS 分别转发。菜单栏端口、模式和每秒流量与实际活动一致。
3. 应用新端口且已有一条 TCP 连接时，旧连接继续收发，新连接使用新配置。故意占用目标端口后 Apply 返回 `BIND_FAILED`，界面保留旧代号与监听端口。
4. 用用户样例检查严格导入和节点转换。诊断允许定位 33 条 RULE-SET 和 1 条 GEOIP。转换成功给出 58 个节点和 22 个导入组，Apply 后另有内核生成的 GLOBAL。
5. 暂缓 UI 消费直到发生丢事件，恢复后状态和连接列表收敛，已接受命令应答仍可取回。用 17 个未取回的请求验证入队压力处理。配置更新后检查旧测量结果的处理。
6. 在 macOS 上记录启用前的系统代理状态，检查混合端口、只 HTTP 和只 SOCKS 各自映射。运行中换端口后系统设置更新。Stop 或正常退出恢复原状态。验证程序异常退出后的恢复路径，以及权限不足时的错误界面。
