import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct RootView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        NavigationSplitView {
            List(selection: $model.selectedPage) {
                ForEach(AppModel.Page.allCases) { page in
                    Label(page.title, systemImage: page.symbol)
                        .tag(page)
                }
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 168, ideal: 188)
            .safeAreaInset(edge: .bottom) {
                sidebarStatus
            }
        } detail: {
            detail
                .navigationTitle(model.selectedPage.title)
                .toolbar {
                    ToolbarItem(placement: .primaryAction) {
                        Button(model.snapshot.running ? "停止" : "启动") {
                            model.toggleRunning()
                        }
                        .disabled(model.busy || !model.snapshot.hasConfig && !model.snapshot.running)
                    }
                }
        }
        .overlay(alignment: .top) {
            if !model.banner.isEmpty {
                Text(model.banner)
                    .font(.callout)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(.red.opacity(0.92), in: Capsule())
                    .foregroundStyle(.white)
                    .padding(.top, 8)
                    .onTapGesture { model.banner = "" }
            }
        }
    }

    @ViewBuilder private var detail: some View {
        switch model.selectedPage {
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
            HStack(spacing: 6) {
                Circle()
                    .fill(model.snapshot.running ? Color.green : Color.secondary)
                    .frame(width: 8, height: 8)
                Text(model.snapshot.running ? "运行中" : "未启动")
                    .font(.caption.weight(.semibold))
            }
            Text("↓ \(formatRate(model.snapshot.traffic.downloadSpeed))")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
            Text("↑ \(formatRate(model.snapshot.traffic.uploadSpeed))")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
    }
}

struct OverviewView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                header
                speedCard
                HStack(alignment: .top, spacing: 16) {
                    modeCard
                    proxyCard
                }
                if !model.snapshot.warnings.isEmpty {
                    warningCard
                }
            }
            .padding(20)
        }
    }

    private var header: some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 4) {
                Text(model.snapshot.profileName.isEmpty ? "尚未导入配置" : model.snapshot.profileName)
                    .font(.title2.weight(.semibold))
                Text(model.snapshot.hasConfig ? "出站模式：\(modeTitle(model.snapshot.mode))" : "导入 Clash YAML 或 HTTPS 订阅后即可启动")
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button(model.snapshot.running ? "停止代理" : "启动代理") {
                model.toggleRunning()
            }
            .keyboardShortcut(.return, modifiers: .command)
            .buttonStyle(.borderedProminent)
            .disabled(model.busy || (!model.snapshot.hasConfig && !model.snapshot.running))
        }
    }

    private var speedCard: some View {
        GroupBox("流量") {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    stat("下载", formatRate(model.snapshot.traffic.downloadSpeed), formatBytes(model.snapshot.traffic.downloadTotal))
                    Divider().frame(height: 36)
                    stat("上传", formatRate(model.snapshot.traffic.uploadSpeed), formatBytes(model.snapshot.traffic.uploadTotal))
                }
                SpeedChart(samples: model.speeds)
                    .frame(height: 72)
            }
            .padding(4)
        }
    }

    private var modeCard: some View {
        GroupBox("出站模式") {
            Picker("模式", selection: Binding(
                get: { model.snapshot.mode },
                set: { model.setMode($0) }
            )) {
                Text("规则").tag("rule")
                Text("全局").tag("global")
                Text("直连").tag("direct")
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(4)
        }
    }

    private var proxyCard: some View {
        GroupBox("系统代理") {
            VStack(alignment: .leading, spacing: 8) {
                Toggle("接管系统 HTTP / SOCKS", isOn: Binding(
                    get: { model.snapshot.systemProxy },
                    set: { model.setSystemProxy($0) }
                ))
                .disabled(!model.snapshot.running && !model.snapshot.systemProxy)
                Text("默认只监听 \(model.snapshot.listen.bind)。停止代理时会恢复原来的系统设置。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(4)
        }
    }

    private var warningCard: some View {
        GroupBox("配置提示") {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(model.snapshot.warnings, id: \.self) { warning in
                    Text(warning).font(.caption)
                }
            }
            .padding(4)
        }
    }

    private func stat(_ title: String, _ rate: String, _ total: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(rate).font(.title3.monospacedDigit().weight(.semibold))
            Text("累计 \(total)").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct SpeedChart: View {
    var samples: [Double]

    var body: some View {
        Canvas { context, size in
            let maxValue = max(samples.max() ?? 1, 1)
            var path = Path()
            for (index, sample) in samples.enumerated() {
                let x = size.width * CGFloat(index) / CGFloat(max(samples.count - 1, 1))
                let y = size.height - size.height * CGFloat(sample / maxValue)
                if index == 0 { path.move(to: CGPoint(x: x, y: y)) }
                else { path.addLine(to: CGPoint(x: x, y: y)) }
            }
            context.stroke(path, with: .color(Color.accentColor), lineWidth: 1.5)
        }
    }
}

struct PoliciesView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    Text("按策略组选择出站。自动测速、故障转移和负载均衡会自己挑节点。")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button(model.testing ? "测试中…" : "测试全部延迟") { model.test("") }
                        .disabled(model.testing || !model.snapshot.hasConfig)
                }
                if model.snapshot.groups.isEmpty {
                    ContentUnavailableView("没有策略组", systemImage: "point.3.connected.trianglepath.dotted", description: Text("导入配置后会显示在这里。"))
                }
                ForEach(model.snapshot.groups) { group in
                    GroupBox {
                        VStack(alignment: .leading, spacing: 0) {
                            HStack {
                                Text(kindTitle(group.kind)).font(.caption).foregroundStyle(.secondary)
                                Spacer()
                                if group.kind == "select" {
                                    Text("当前 \(group.now)").font(.caption.monospacedDigit())
                                } else {
                                    Button("测速") { model.test(group.name) }.font(.caption)
                                }
                            }
                            .padding(.bottom, 6)
                            ForEach(group.proxies, id: \.self) { name in
                                proxyRow(group: group, name: name)
                                if name != group.proxies.last { Divider() }
                            }
                        }
                        .padding(4)
                    } label: {
                        Text(group.name)
                    }
                }
            }
            .padding(20)
        }
    }

    private func proxyRow(group: GroupState, name: String) -> some View {
        let proxy = model.snapshot.proxies.first { $0.name == name }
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
            .padding(.vertical, 6)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(group.kind != "select")
    }

    @ViewBuilder private func delayLabel(_ proxy: ProxyState?) -> some View {
        if let proxy, proxy.hasDelay {
            Text("\(proxy.delayMs) ms")
                .font(.caption.monospacedDigit())
                .foregroundStyle(proxy.delayMs < 200 ? Color.green : (proxy.delayMs < 600 ? Color.orange : Color.red))
        } else if let proxy, !proxy.error.isEmpty {
            Text("失败")
                .font(.caption)
                .foregroundStyle(.red)
                .help(proxy.error)
        } else {
            Text("—").font(.caption).foregroundStyle(.tertiary)
        }
    }
}

struct ConnectionsView: View {
    @EnvironmentObject private var model: AppModel

    var rows: [ConnectionState] {
        model.snapshot.connections.filter { connection in
            (model.showConnectionHistory || connection.active) &&
            (model.connectionQuery.isEmpty || connection.destination.localizedCaseInsensitiveContains(model.connectionQuery) || connection.rule.localizedCaseInsensitiveContains(model.connectionQuery))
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
                TextField("搜索目标或规则", text: $model.connectionQuery)
                    .textFieldStyle(.roundedBorder)
                Spacer()
            }
            .padding(12)
            Table(rows) {
                TableColumn("目标") { Text($0.destination).lineLimit(1) }
                TableColumn("网络") { Text($0.network).frame(width: 36) }.width(50)
                TableColumn("规则") { Text($0.rule).lineLimit(1) }
                TableColumn("策略") { Text($0.chain).lineLimit(1) }
                TableColumn("上传") { Text(formatBytes($0.upload)).monospacedDigit() }.width(80)
                TableColumn("下载") { Text(formatBytes($0.download)).monospacedDigit() }.width(80)
                TableColumn("操作") { connection in
                    if connection.active {
                        Button("关闭") { model.close(connection.id) }
                            .buttonStyle(.borderless)
                    } else {
                        Text("已结束").foregroundStyle(.secondary)
                    }
                }.width(70)
            }
        }
    }
}

struct RulesView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(spacing: 0) {
            TextField("搜索规则", text: $model.ruleQuery)
                .textFieldStyle(.roundedBorder)
                .padding(12)
            Table(model.snapshot.rules.filter { model.ruleQuery.isEmpty || $0.text.localizedCaseInsensitiveContains(model.ruleQuery) }) {
                TableColumn("类型") { Text($0.type) }.width(140)
                TableColumn("内容") { Text($0.payload).lineLimit(1) }
                TableColumn("策略") { Text($0.target) }.width(140)
            }
        }
    }
}

struct LogsView: View {
    @EnvironmentObject private var model: AppModel

    var rows: [LogState] {
        model.snapshot.logs.filter { model.logLevelFilter == "all" || $0.level == model.logLevelFilter }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Picker("级别", selection: $model.logLevelFilter) {
                    Text("全部").tag("all")
                    Text("信息").tag("info")
                    Text("警告").tag("warning")
                    Text("错误").tag("error")
                }
                .pickerStyle(.segmented)
                .frame(width: 280)
                Spacer()
            }
            .padding(12)
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        ForEach(rows) { log in
                            Text(line(log))
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(color(log.level))
                                .id(log.id)
                                .textSelection(.enabled)
                        }
                    }
                    .padding(.horizontal, 12)
                    .padding(.bottom, 12)
                }
                .onChange(of: rows.last?.id) { _, id in
                    if let id { proxy.scrollTo(id, anchor: .bottom) }
                }
            }
        }
    }

    private func line(_ log: LogState) -> String {
        let date = Date(timeIntervalSince1970: Double(log.unixMs) / 1000)
        return "\(date.formatted(date: .omitted, time: .standard))  \(log.level.uppercased())  \(log.message)"
    }

    private func color(_ level: String) -> Color {
        switch level {
        case "error": .red
        case "warning": .orange
        default: .primary
        }
    }
}

struct ProfilesView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Button("导入 YAML…") { model.showImporter = true }
                Button("使用示例配置") { model.useBundledExample() }
                Spacer()
            }
            GroupBox("HTTPS 订阅") {
                HStack {
                    TextField("https://example.com/config.yaml", text: $model.subscriptionURL)
                        .textFieldStyle(.roundedBorder)
                    TextField("User-Agent", text: $model.userAgent)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 180)
                    Button(model.busy ? "下载中…" : "下载") { model.fetchSubscription() }
                        .disabled(model.busy)
                }
                .padding(4)
            }
            List(model.profileFiles, id: \.self) { name in
                HStack {
                    Image(systemName: name == model.snapshot.profileName ? "checkmark.circle.fill" : "doc")
                    Text(name)
                    Spacer()
                    Button("使用") { model.activateProfile(name) }
                        .buttonStyle(.borderless)
                }
            }
            if !model.banner.isEmpty {
                Text(model.banner).foregroundStyle(.red)
            }
            Spacer()
        }
        .padding(20)
        .fileImporter(isPresented: $model.showImporter, allowedContentTypes: [.plainText, .data]) { result in
            guard case .success(let url) = result else { return }
            guard url.startAccessingSecurityScopedResource() else { return }
            defer { url.stopAccessingSecurityScopedResource() }
            if let text = try? String(contentsOf: url, encoding: .utf8) {
                model.importYAML(text, name: url.lastPathComponent)
            } else {
                model.banner = "无法读取 \(url.lastPathComponent)"
            }
        }
    }
}

struct SettingsView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Form {
            Section("监听") {
                TextField("混合端口", text: $model.mixedPort)
                TextField("HTTP 端口", text: $model.httpPort)
                TextField("SOCKS 端口", text: $model.socksPort)
                Toggle("允许局域网连接", isOn: $model.allowLan)
                Text("默认关闭。只在你明确需要让同一网络里的设备使用这台电脑时再打开。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Button("应用监听设置") { model.applyListen() }
                    .disabled(model.busy)
            }
            Section("当前绑定") {
                LabeledContent("地址", value: model.snapshot.listen.bind)
                LabeledContent("混合", value: port(model.snapshot.listen.mixedPort))
                LabeledContent("HTTP", value: port(model.snapshot.listen.httpPort))
                LabeledContent("SOCKS", value: port(model.snapshot.listen.socksPort))
                LabeledContent("DNS", value: model.snapshot.listen.dnsEnabled ? model.snapshot.listen.dnsListen : "关闭")
            }
            Section("内核") {
                LabeledContent("版本", value: model.snapshot.version.isEmpty ? "0.1.0" : model.snapshot.version)
                Text("界面不直接做网络转发。流量进入本地端口后，由 Rust 内核按规则选择出站。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .padding(8)
    }

    private func port(_ value: UInt32) -> String {
        value == 0 ? "关闭" : String(value)
    }
}

struct MenuBarView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Circle()
                    .fill(model.snapshot.running ? Color.green : Color.secondary)
                    .frame(width: 8, height: 8)
                Text(model.snapshot.running ? "Malachi 运行中" : "Malachi 未启动")
                    .font(.headline)
                Spacer()
            }
            HStack {
                Text("↓ \(formatRate(model.snapshot.traffic.downloadSpeed))")
                Text("↑ \(formatRate(model.snapshot.traffic.uploadSpeed))")
            }
            .font(.body.monospacedDigit())
            Picker("模式", selection: Binding(
                get: { model.snapshot.mode },
                set: { model.setMode($0) }
            )) {
                Text("规则").tag("rule")
                Text("全局").tag("global")
                Text("直连").tag("direct")
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            Toggle("系统代理", isOn: Binding(
                get: { model.snapshot.systemProxy },
                set: { model.setSystemProxy($0) }
            ))
            .disabled(!model.snapshot.running && !model.snapshot.systemProxy)
            HStack {
                Button(model.snapshot.running ? "停止" : "启动") { model.toggleRunning() }
                    .buttonStyle(.borderedProminent)
                    .disabled(!model.snapshot.hasConfig && !model.snapshot.running)
                Button("打开主窗口") {
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                }
                Spacer()
                Button("退出") { NSApp.terminate(nil) }
            }
        }
        .padding(14)
        .frame(width: 320)
    }
}
