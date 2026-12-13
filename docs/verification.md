# Malachi 0.3.0 验收记录

基础版本为 `016a600`。本轮验证在 Linux x86_64 上使用 Rust 1.100.1、Swift 6.2.1 完成。没有使用服务商的订阅、真实节点或远程规则正文。压缩包中只包含示例凭据。

## 实际配置的离线回放

| 项目 | 结果 |
| --- | --- |
| 严格导入 | 58 个 AnyTLS 节点，1 个直连别名，22 个手动策略组。运行时另加 GLOBAL。 |
| 顶层路由 | 13 条去重后的直连规则、1 条 UDP 443 拒绝规则、33 条 RULE-SET、1 条 GEOIP CN、1 条 FINAL，共 49 条。 |
| 手动选择 | 遍历 22 个组中的 1,260 个成员引用，逐项切换，核对出站路径中的首个选中成员。 |
| 远程规则 | 为 33 个来源逐个注入不同的本地域名样本。每次断言命中的规则名、对应策略、可展开的出口。另用本地测试网段核对 GEOIP 和兜底。 |
| DNS | 配置包含 3 个加密解析上游、2 个普通上游，并启用节点 Host 映射。独立测试验证两类上游交换书写顺序时，转换结果保持一致。 |
| 更新 | 托管头间隔为 43,200 秒。规则集有效期均为 86,400 秒。更新配置和刷新缓存有各自的时钟，资源有效期在 Apply 时检查。 |
| 需注意 | 58 个节点均显式关闭证书校验。保留原选项并在预检中告警。未加载策略组远程图标，DNS 监听不会修改系统路由。 |

上述方法验证配置结构、规则引用和策略路径。第三方规则正文的语法、远程服务是否可达、节点账号有效性以及真实网络速度仍需单独验证。

## 自动化测试

| 测试 | 结果 | 覆盖内容 |
| --- | --- | --- |
| Rust 工作区 | 26 个核心测试和 1 个 FFI 测试通过 | 规则等价性、DNS 失败语义、别名循环、缓存损坏、取消更新、选择持久化、队列丢事件与唤醒 |
| 本机协议与运行时 | 17 项通过 | HTTP、SOCKS、AnyTLS、Shadowsocks、Trojan、VLESS、热重载、端口冲突、DNS 监听回滚和 FFI 启停 |
| Swift 真实控制链路 | 13 项通过 | C ABI 握手、预检、嵌套路径、切换、无效配置、监听覆盖、重启、更新计划、大目录分页 |
| 配置预检 | 4 个内置样例及 1 份外部配置通过 | 严格模式失败会返回非零退出码 |
| 静态检查 | 通过 | Rust 格式和 Clippy 警告视作错误，全部应用 Swift 文件通过语法解析 |

AnyTLS 独立回显对端在本机使用 TLS。测试覆盖顺序复用、UDP over TCP v2 和八路并发。并发测试中每路同时收发 524,325 字节，各路内容不同，末帧不对齐，逐字节核对。DNS 测试的 100 个同名并发 A 查询只向本地模拟上游发出 1 次请求。

Swift 测试使用实际的 AppModel、Bridge、SwiftProtobuf、C 头文件和 Rust 静态库。在 Linux 上只为 SwiftUI 的观察和绑定提供空实现。批量场景有 129 个节点、71 个声明组和 1 个 GLOBAL，节点、组和成员均跨越 64 项分页边界。连续提交 17 次选择，校验最后路径、完整列表和切回小配置后的清理。

## 规则集性能

`./scripts/bench-rules.sh` 单独运行工作区默认跳过的 Release 微基准。生成 33 份规则集，每份 2,000 条，完整域名和后缀各半。两种算法按相同顺序查找相同域名，先对比结果，再取各 5 轮的中位数。每轮至少 60 毫秒，表格单位为每次查询的微秒。

| 场景 | 逐条匹配参考实现 | 索引匹配 | 逐条耗时 ÷ 索引耗时 |
| --- | ---: | ---: | ---: |
| 首条命中 | 0.0078 | 0.0257 | 0.30 |
| 中部命中 | 372.6444 | 1.2002 | 310.48 |
| 末尾命中 | 448.6040 | 3.1600 | 141.96 |
| 全部未命中 | 354.5736 | 2.1284 | 166.59 |

索引在首条命中时多耗时 17.9 纳秒，收益集中在需要扫描大量规则的路径。表内参考实现调用当前版本的单条匹配函数逐项检查。测试只计规则查找，排除了索引构建、DNS、TLS、网络和界面刷新，不能据此推算整体代理吞吐量或 Mac 上的实际耗时。

## 在项目根目录复现

```bash
./scripts/test.sh
./scripts/test-controls.sh
./scripts/bench-rules.sh
cargo clippy --manifest-path core/Cargo.toml --workspace --locked --all-targets -- -D warnings
```

严格预检本地配置只输出汇总。第二条测试命令针对包含 RULE-SET、GEOIP CN 和 FINAL 的本次配置结构，使用本地测试数据。请把示例路径换成配置文件路径。

```bash
profile="$HOME/Downloads/provider.conf"
./scripts/test.sh "$profile"
MALACHI_SURGE_FIXTURE="$profile" cargo test --manifest-path core/Cargo.toml \
  --locked -p malachi-core provider_profile_offline -- --nocapture
```

`malachi-live` 是另一个需要联网的独立测试程序，包含特定组名与站点的预期路径。以上命令均不会运行它。

## 尚需在 Apple Silicon 上验收

1. 用 `./scripts/build-app.sh` 构建，确认签名校验通过，打开窗口和菜单栏。先使用直连示例检查启停。
2. 完整导入配置，查看首次装载各远程规则的告警。任选一个嵌套策略组，分别从窗口、菜单栏切换，比较新连接的实际出口和已有连接记录。
3. 自行确认订阅来源可信后再启用托管更新。观察网络失败、新增校验告警、正常更新和下一次检查时间。
4. 记录原系统代理，验证启用、运行中更改端口、停止和重新打开后的恢复。检查局域网监听与认证配置。

## 对照资料

- [Surge 托管配置](https://manual.nssurge.com/profile/managed-profile.html)
- [规则执行顺序和 DNS](https://manual.nssurge.com/rules/overview.html)
- [外部规则集](https://manual.nssurge.com/rules/ruleset.html)
- [域名规则](https://manual.nssurge.com/rules/domain.html)
- [DNS 上游](https://manual.nssurge.com/dns/dns-server.html)
