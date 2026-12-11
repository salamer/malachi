import AppKit
import Charts
import SwiftUI
import UniformTypeIdentifiers

struct RootView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        NavigationSplitView {
            List(selection: model.pageBinding) {
                ForEach(AppPage.allCases) { page in
                    Label(page.title, systemImage: page.symbol)
                        .tag(page)
                }
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 168, ideal: 196)
            .safeAreaInset(edge: .bottom) { sidebarStatus }
        } detail: {
            detail
                .navigationTitle(model.page.title)
                .toolbar {
                    ToolbarItem(placement: .primaryAction) {
                        Button(model.running ? "停止" : "启动") { model.toggleRunning() }
                            .malachiProminent()
                            .disabled(model.busy || (!model.hasConfig && !model.running))
                    }
                }
        }
        .malachiWindowBackground()
        .overlay(alignment: .top) { banner }
        .sheet(item: $model.inspection) { sheet in
            InspectionView(sheet: sheet)
                .environmentObject(model)
        }
    }

    @ViewBuilder private var detail: some View {
        switch model.page {
        case .overview: OverviewView()
        case .policies: PoliciesView()
        case .connections: ConnectionsView()
        case .rules: RulesView()
        case .logs: LogsView()
        case .profiles: ProfilesView()
        case .settings: SettingsView()
        }
    }

    private var sidebarStatus: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Circle()
                    .fill(model.running ? Color.green : Color.secondary)
                    .frame(width: 8, height: 8)
                Text(model.running ? "运行中" : "未启动")
                    .font(.caption.weight(.semibold))
            }
            Text("↓ \(formatRate(model.traffic.downloadSpeed))")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
            Text("↑ \(formatRate(model.traffic.uploadSpeed))")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
    }

    @ViewBuilder private var banner: some View {
        if !model.banner.isEmpty {
            Text(model.banner)
                .font(.callout)
                .multilineTextAlignment(.leading)
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .malachiCard()
                .padding(.top, 8)
                .padding(.horizontal, 24)
                .onTapGesture { model.banner = "" }
        }
    }
}

struct OverviewView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        GlassScreen {
            VStack(alignment: .leading, spacing: 16) {
                header
                if model.listsStale {
                    Text("监控记录不完整，正在重新同步。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                trafficCard
                policyChart
                HStack(alignment: .top, spacing: 16) {
                    modeCard
                    proxyCard
                }
                if !model.warnings.isEmpty { warningCard }
            }
        }
    }

    private var header: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 4) {
                Text(model.profileName.isEmpty ? "尚未导入配置" : model.profileName)
                    .font(.system(.title2, design: .rounded).weight(.semibold))
                Text(model.hasConfig ? "出站模式：\(model.mode.title)" : "导入 Clash 或 Surge 配置后即可启动")
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button(model.running ? "停止代理" : "启动代理") { model.toggleRunning() }
                .keyboardShortcut(.return, modifiers: .command)
                .malachiProminent()
                .disabled(model.busy || (!model.hasConfig && !model.running))
        }
    }

    private var trafficCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("流量").font(.headline)
            HStack {
                stat("下载", formatRate(model.traffic.downloadSpeed), formatBytes(model.traffic.download))
                Divider().frame(height: 36)
                stat("上传", formatRate(model.traffic.uploadSpeed), formatBytes(model.traffic.upload))
            }
            TrafficChart(samples: model.speeds)
                .frame(height: 160)
        }
        .malachiCard()
    }

    private var policyChart: some View {
        let rows = policyLoads
        return VStack(alignment: .leading, spacing: 12) {
            Text("活动连接").font(.headline)
            if rows.isEmpty {
                Text(model.running ? "当前没有活动连接" : "启动代理后，这里按策略显示正在走的流量")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, minHeight: 80, alignment: .leading)
            } else {
                Chart(rows) { row in
                    BarMark(
                        x: .value("字节", row.bytes),
                        y: .value("策略", row.policy)
                    )
                    .foregroundStyle(by: .value("策略", row.policy))
                    .annotation(position: .trailing) {
                        Text(formatBytes(UInt64(row.bytes)))
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                .chartLegend(.hidden)
                .chartXAxis(.hidden)
                .frame(height: CGFloat(max(rows.count, 1)) * 36)
            }
        }
        .malachiCard()
    }

    private var policyLoads: [PolicyLoad] {
        let active = model.connections.filter(\.active)
        let grouped = Dictionary(grouping: active, by: \.policy)
        return grouped.map { policy, rows in
            PolicyLoad(
                policy: policy.isEmpty ? "未分类" : policy,
                bytes: rows.reduce(0) { $0 + $1.upload + $1.download },
                count: rows.count
            )
        }
        .sorted { $0.bytes > $1.bytes }
        .prefix(6)
        .map { $0 }
    }

    private var modeCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("出站模式").font(.headline)
            Picker("模式", selection: Binding(get: { model.mode }, set: { model.setMode($0) })) {
                ForEach(OutboundMode.allCases) { mode in
                    Text(mode.title).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .malachiCard()
    }

    private var proxyCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("系统代理").font(.headline)
            Toggle("接管 HTTP / SOCKS", isOn: Binding(
                get: { model.systemProxy.enabled },
                set: { model.setSystemProxy($0) }
            ))
            .disabled(!model.systemProxySupported || (!model.running && model.systemProxy != .enabled && model.systemProxy != .restorePending))
            Text(model.systemProxy.title)
                .font(.caption)
                .foregroundStyle(.secondary)
            if model.systemProxy == .restorePending {
                Button("再次恢复") { model.setSystemProxy(false) }
                    .malachiGlassButton()
            }
            Text(listenSummary)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .malachiCard()
    }

    private var warningCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("配置提示").font(.headline)
            ForEach(model.warnings, id: \.self) { warning in
                Text(warning).font(.caption)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .malachiCard()
    }

    private var listenSummary: String {
        let listen = model.running ? model.active : model.configured
        let bind = listen.bind.isEmpty ? "127.0.0.1" : listen.bind
        return "当前 \(bind)，混合 \(portLabel(listen.mixed))，HTTP \(portLabel(listen.http))，SOCKS \(portLabel(listen.socks))"
    }

    private func stat(_ title: String, _ rate: String, _ total: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(rate).font(.system(.title3, design: .rounded).monospacedDigit().weight(.semibold))
            Text("累计 \(total)").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct PolicyLoad: Identifiable {
    var policy: String
    var bytes: UInt64
    var count: Int
    var id: String { policy }
}

struct TrafficChart: View {
    var samples: [RateSample]

    private var points: [RatePoint] {
        samples.flatMap { sample in
            [
                RatePoint(id: "\(sample.id)-down", tick: sample.id, direction: "下载", value: sample.download),
                RatePoint(id: "\(sample.id)-up", tick: sample.id, direction: "上传", value: sample.upload),
            ]
        }
    }

    var body: some View {
        if samples.count < 2 {
            Text("速率图会在有流量采样后出现")
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        } else {
            Chart(points) { point in
                AreaMark(
                    x: .value("采样", point.tick),
                    y: .value("字节/秒", point.value),
                    series: .value("方向", point.direction)
                )
                .interpolationMethod(.catmullRom)
                .foregroundStyle(by: .value("方向", point.direction))
                LineMark(
                    x: .value("采样", point.tick),
                    y: .value("字节/秒", point.value),
                    series: .value("方向", point.direction)
                )
                .interpolationMethod(.catmullRom)
                .foregroundStyle(by: .value("方向", point.direction))
            }
            .chartForegroundStyleScale([
                "下载": Color.blue,
                "上传": Color.orange,
            ])
            .chartLegend(position: .top, alignment: .leading)
            .chartXAxis(.hidden)
            .chartYAxis {
                AxisMarks(position: .leading) { value in
                    AxisGridLine()
                    AxisValueLabel {
                        if let number = value.as(Double.self) {
                            Text(shortRate(UInt64(max(number, 0))))
                                .font(.caption2.monospacedDigit())
                        }
                    }
                }
            }
        }
    }
}

private struct RatePoint: Identifiable {
    var id: String
    var tick: Int
    var direction: String
    var value: Double
}

struct PoliciesView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        GlassScreen {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    Text("手动组可以指定节点。测速、故障转移和负载均衡由内核选择。")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button(model.testing ? "测试中…" : "测试全部延迟") { model.test("") }
                        .malachiGlassButton()
                        .disabled(model.testing || !model.hasConfig)
                }
                if model.groups.isEmpty {
                    ContentUnavailableView("没有策略组", systemImage: "point.3.connected.trianglepath.dotted", description: Text("导入配置后会显示在这里。"))
                }
                ForEach(model.groups) { group in
                    groupCard(group)
                }
            }
        }
    }

    private func groupCard(_ group: GroupRow) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(group.name).font(.headline)
                    Text("\(kindTitle(group.kind)) · \(group.memberCount) 个成员")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if group.kind != "select" {
                    Button("测速") { model.test(group.name) }
                        .malachiGlassButton()
                        .disabled(model.testing)
                }
            }
            let names = model.members[group.name] ?? []
            if names.isEmpty {
                Text("正在读取成员")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            ForEach(names, id: \.self) { name in
                proxyRow(group: group, name: name)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .malachiCard()
    }

    private func proxyRow(group: GroupRow, name: String) -> some View {
        let proxy = model.proxies.first { $0.name == name }
        let selected = group.now == name
        return Button {
            if group.kind == "select" { model.select(group: group.name, proxy: name) }
        } label: {
            HStack {
                Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(selected ? Color.accentColor : .secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text(name)
                    if let proxy, !proxy.server.isEmpty {
                        Text("\(kindTitle(proxy.kind))  \(proxy.server):\(proxy.port)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else if name == "DIRECT" || name == "REJECT" {
                        Text(name == "DIRECT" ? "直接连接" : "拒绝连接")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                delayLabel(proxy)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(group.kind != "select")
    }

    @ViewBuilder private func delayLabel(_ proxy: ProxyRow?) -> some View {
        if let proxy, let delay = proxy.delayMs {
            Text("\(delay) ms")
                .font(.caption.monospacedDigit())
                .foregroundStyle(delay < 200 ? Color.green : (delay < 600 ? Color.orange : Color.red))
        } else if let proxy, !proxy.error.isEmpty {
            Text("失败").font(.caption).foregroundStyle(.red).help(proxy.error)
        } else {
            Text("—").font(.caption).foregroundStyle(.tertiary)
        }
    }
}

struct ConnectionsView: View {
    @EnvironmentObject private var model: AppModel

    var rows: [ConnectionRow] {
        model.connections.filter { connection in
            (model.showConnectionHistory || connection.active)
                && (model.connectionQuery.isEmpty
                    || connection.destination.localizedCaseInsensitiveContains(model.connectionQuery)
                    || connection.rule.localizedCaseInsensitiveContains(model.connectionQuery)
                    || connection.host.localizedCaseInsensitiveContains(model.connectionQuery))
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Picker("范围", selection: $model.showConnectionHistory) {
                    Text("活动").tag(false)
                    Text("全部").tag(true)
                }
                .pickerStyle(.segmented)
                .frame(width: 180)
                .onChange(of: model.showConnectionHistory) { _, _ in model.refreshHistory() }
                TextField("搜索目标或规则", text: $model.connectionQuery)
                    .textFieldStyle(.roundedBorder)
                if model.connectionsHaveMore {
                    Button("更早的连接") { model.loadMoreConnections() }
                        .malachiGlassButton()
                }
            }
            .padding(12)
            Table(rows) {
                TableColumn("目标") { Text($0.destination).lineLimit(1) }
                TableColumn("网络") { Text($0.network) }.width(52)
                TableColumn("规则") { Text($0.rule).lineLimit(1) }
                TableColumn("策略") { Text($0.policy).lineLimit(1) }.width(90)
                TableColumn("出口") { Text($0.leaf).lineLimit(1) }.width(110)
                TableColumn("路径") { Text($0.chain.joined(separator: " → ")).lineLimit(1) }
                TableColumn("上传") { Text(formatBytes($0.upload)).monospacedDigit() }.width(72)
                TableColumn("下载") { Text(formatBytes($0.download)).monospacedDigit() }.width(72)
                TableColumn("") { connection in
                    if connection.active {
                        Button("关闭") { model.closeConnection(connection.id) }
                            .buttonStyle(.borderless)
                    } else {
                        Text("已结束").foregroundStyle(.secondary)
                    }
                }.width(64)
            }
        }
    }
}

struct RulesView: View {
    @EnvironmentObject private var model: AppModel

    var rows: [RuleRow] {
        model.rules.filter {
            model.ruleQuery.isEmpty || $0.text.localizedCaseInsensitiveContains(model.ruleQuery) || $0.payload.localizedCaseInsensitiveContains(model.ruleQuery)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            TextField("搜索规则", text: $model.ruleQuery)
                .textFieldStyle(.roundedBorder)
                .padding(12)
            Table(rows) {
                TableColumn("类型") { Text($0.type) }.width(150)
                TableColumn("内容") { Text($0.payload).lineLimit(1) }
                TableColumn("策略") { Text($0.target) }.width(140)
            }
        }
    }
}

struct LogsView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Picker("级别", selection: Binding(get: { model.logLevel }, set: { model.setLogLevel($0) })) {
                    Text("调试").tag(Malachi_V2_LogLevel.debug)
                    Text("信息").tag(Malachi_V2_LogLevel.info)
                    Text("警告").tag(Malachi_V2_LogLevel.warning)
                    Text("错误").tag(Malachi_V2_LogLevel.error)
                    Text("静默").tag(Malachi_V2_LogLevel.silent)
                }
                .pickerStyle(.segmented)
                .frame(width: 360)
                Spacer()
                if model.logsHaveMore {
                    Button("更早的日志") { model.loadMoreLogs() }
                        .malachiGlassButton()
                }
            }
            .padding(12)
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 4) {
                    ForEach(model.logs) { log in
                        Text("\(formatWhen(log.unixMs))  \(logTitle(log.level))  \(log.message)")
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(logColor(log.level))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .padding(.horizontal, 12)
                .padding(.bottom, 12)
            }
        }
    }

    private func logColor(_ level: Malachi_V2_LogLevel) -> Color {
        switch level {
        case .error: .red
        case .warning: .orange
        case .debug: .secondary
        default: .primary
        }
    }
}

struct ProfilesView: View {
    @EnvironmentObject private var model: AppModel
    private let importTypes: [UTType] = {
        var types: [UTType] = [.plainText, .data]
        for ext in ["yaml", "yml", "conf"] {
            if let type = UTType(filenameExtension: ext) { types.append(type) }
        }
        return types
    }()

    var body: some View {
        GlassScreen {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    Button("导入文件…") { model.showImporter = true }
                        .malachiGlassButton()
                    Button("打开配置文件夹") {
                        NSWorkspace.shared.open(model.configDirectory())
                    }
                    .malachiGlassButton()
                    Button("直连示例") { model.useBundled(resource: "config", ext: "yaml", name: "示例配置.yaml") }
                        .malachiGlassButton()
                    Button("Surge 示例") { model.useBundled(resource: "config.surge", ext: "conf", name: "Surge 示例.conf") }
                        .malachiGlassButton()
                    Spacer()
                }
                VStack(alignment: .leading, spacing: 10) {
                    Text("HTTPS 订阅").font(.headline)
                    HStack {
                        TextField("https://example.com/config.yaml", text: $model.subscriptionURL)
                            .textFieldStyle(.roundedBorder)
                        TextField("User-Agent", text: $model.userAgent)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 180)
                        Button(model.busy ? "下载中…" : "下载并检查") { model.fetchSubscription() }
                            .malachiProminent()
                            .disabled(model.busy)
                    }
                    Text("下载后先检查，应用成功才保存。地址里的凭据不会写进日志。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .malachiCard()
                if model.profileFiles.isEmpty {
                    ContentUnavailableView("没有已保存的配置", systemImage: "doc", description: Text("导入或下载后会出现在这里。"))
                } else {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("已保存").font(.headline)
                        ForEach(model.profileFiles, id: \.self) { name in
                            HStack {
                                Image(systemName: name == model.profileName ? "checkmark.circle.fill" : "doc")
                                    .foregroundStyle(name == model.profileName ? Color.accentColor : .secondary)
                                Text(name)
                                Spacer()
                                Button("使用") { model.activateProfile(name) }
                                    .malachiGlassButton()
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .malachiCard()
                }
            }
        }
        .fileImporter(isPresented: $model.showImporter, allowedContentTypes: importTypes) { result in
            guard case .success(let url) = result else { return }
            guard url.startAccessingSecurityScopedResource() else { return }
            defer { url.stopAccessingSecurityScopedResource() }
            if let text = try? String(contentsOf: url, encoding: .utf8) {
                model.importFile(text, name: url.lastPathComponent)
            } else {
                model.banner = "无法按 UTF-8 读取 \(url.lastPathComponent)"
            }
        }
    }
}

struct InspectionView: View {
    @EnvironmentObject private var model: AppModel
    var sheet: InspectionSheet

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(title).font(.title3.weight(.semibold))
            Text("\(sheet.proxyCount) 个节点，\(sheet.groupCount) 个策略组，\(sheet.ruleCount) 条规则")
                .foregroundStyle(.secondary)
            if sheet.nodesOnly {
                Text("只导入节点和策略组。省略的规则会换成 MATCH,REJECT。应用后可以改规则，或切换出站模式。")
                    .font(.callout)
            }
            if sheet.diagnostics.isEmpty {
                Text(sheet.applicable ? "没有诊断。" : "不能应用。")
                    .foregroundStyle(.secondary)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(sheet.diagnostics) { item in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.warning ? "警告" : "错误")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(item.warning ? Color.orange : Color.red)
                                Text(location(item))
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                Text(item.message)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
                .frame(minHeight: 120, maxHeight: 280)
            }
            HStack {
                if sheet.format == .surge, !sheet.applicable, !sheet.nodesOnly {
                    Button("只导入节点和策略组") { model.inspectNodesOnly() }
                        .malachiGlassButton()
                }
                Spacer()
                Button("取消") { model.inspection = nil }
                    .malachiGlassButton()
                if sheet.applicable {
                    Button("应用") { model.applyInspection() }
                        .malachiProminent()
                }
            }
        }
        .padding(20)
        .frame(width: 560)
    }

    private var title: String {
        switch sheet.format {
        case .surge: "Surge 配置"
        case .clashYaml: "Clash YAML"
        default: "配置检查"
        }
    }

    private func location(_ item: DiagnosticLine) -> String {
        var parts: [String] = []
        if !item.code.isEmpty { parts.append(item.code) }
        if !item.path.isEmpty { parts.append(item.path) }
        if let line = item.line { parts.append("第 \(line) 行") }
        return parts.joined(separator: " · ")
    }
}

struct SettingsView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        GlassScreen {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 10) {
                    Text("监听覆盖").font(.headline)
                    Text("留空表示沿用配置。填写 0 会关掉对应端口。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    TextField("混合端口", text: $model.mixedDraft)
                    TextField("HTTP 端口", text: $model.httpDraft)
                    TextField("SOCKS 端口", text: $model.socksDraft)
                    Picker("局域网", selection: $model.lanChoice) {
                        ForEach(LanChoice.allCases) { choice in
                            Text(choice.title).tag(choice)
                        }
                    }
                    Button("应用监听覆盖") { model.applyListen() }
                        .malachiProminent()
                        .disabled(model.busy || !model.hasConfig)
                }
                .malachiCard()
                HStack(alignment: .top, spacing: 16) {
                    listenColumn("配置里的监听", model.configured)
                    listenColumn("正在监听", model.active)
                }
                VStack(alignment: .leading, spacing: 8) {
                    Text("启动").font(.headline)
                    Toggle("打开应用后启动代理", isOn: $model.startWhenReady)
                        .onChange(of: model.startWhenReady) { _, value in
                            UserDefaults.standard.set(value, forKey: "startWhenReady")
                        }
                    Text("内核 \(model.coreVersion.isEmpty ? "0.2.0" : model.coreVersion)。流量在 Rust 里转发，界面只提交命令。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .malachiCard()
            }
        }
    }

    private func listenColumn(_ title: String, _ listen: ListenInfo) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.headline)
            LabeledContent("地址", value: listen.bind.isEmpty ? "—" : listen.bind)
            LabeledContent("混合", value: portLabel(listen.mixed))
            LabeledContent("HTTP", value: portLabel(listen.http))
            LabeledContent("SOCKS", value: portLabel(listen.socks))
            LabeledContent("局域网", value: listen.allowLan ? "允许" : "关闭")
            LabeledContent("DNS", value: listen.dns ?? "关闭")
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .malachiCard()
    }
}

