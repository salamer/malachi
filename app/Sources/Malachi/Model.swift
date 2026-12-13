import Foundation
#if canImport(SwiftUI)
import SwiftUI
#endif

enum AppPage: String, CaseIterable, Identifiable {
    case overview, policies, connections, rules, logs, profiles, settings
    var id: String { rawValue }
    var title: String {
        switch self {
        case .overview: "概况"
        case .policies: "策略"
        case .connections: "连接"
        case .rules: "规则"
        case .logs: "日志"
        case .profiles: "配置"
        case .settings: "设置"
        }
    }
    var symbol: String {
        switch self {
        case .overview: "gauge.with.dots.needle.67percent"
        case .policies: "point.3.connected.trianglepath.dotted"
        case .connections: "arrow.left.arrow.right"
        case .rules: "list.bullet.rectangle"
        case .logs: "text.alignleft"
        case .profiles: "doc.text"
        case .settings: "gearshape"
        }
    }
}

enum OutboundMode: String, CaseIterable, Identifiable {
    case rule, global, direct
    var id: String { rawValue }
    var title: String {
        switch self {
        case .rule: "规则"
        case .global: "全局"
        case .direct: "直连"
        }
    }
    var proto: Malachi_V2_Mode {
        switch self {
        case .rule: .rule
        case .global: .global
        case .direct: .direct
        }
    }
    init(_ mode: Malachi_V2_Mode) {
        switch mode {
        case .global: self = .global
        case .direct: self = .direct
        default: self = .rule
        }
    }
}

enum SystemProxyStatus: Equatable {
    case unsupported, off, enabled, restorePending, unknown
    var enabled: Bool { self == .enabled }
    var title: String {
        switch self {
        case .unsupported: "这台系统不能改系统代理"
        case .off: "未接管"
        case .enabled: "已接管系统代理"
        case .restorePending: "恢复失败，系统代理仍待还原"
        case .unknown: "未知"
        }
    }
    init(_ state: Malachi_V2_SystemProxyState) {
        switch state {
        case .unsupported: self = .unsupported
        case .off: self = .off
        case .enabled: self = .enabled
        case .restorePending: self = .restorePending
        default: self = .unknown
        }
    }
}

enum LanChoice: String, CaseIterable, Identifiable {
    case inherit, off, on
    var id: String { rawValue }
    var title: String {
        switch self {
        case .inherit: "沿用配置"
        case .off: "仅本机"
        case .on: "允许局域网"
        }
    }
}

struct ListenInfo: Equatable {
    var http: UInt32 = 0
    var socks: UInt32 = 0
    var mixed: UInt32 = 0
    var allowLan = false
    var bind = ""
    var dns: String?
}

struct ProxyRow: Identifiable, Equatable {
    var id: String { name }
    var name: String
    var kind: String
    var server: String
    var port: UInt32
    var udp: Bool
    var delayMs: UInt32?
    var delaySample: UInt64
    var error: String
}

struct GroupRow: Identifiable, Equatable {
    var id: String { name }
    var name: String
    var kind: String
    var now: String
    var memberCount: Int
}

struct RuleRow: Identifiable, Equatable {
    var id: Int
    var type: String
    var payload: String
    var target: String
    var text: String
}

struct ConnectionRow: Identifiable, Equatable {
    var id: UInt64
    var revision: UInt64
    var generation: UInt64
    var network: String
    var source: String
    var destination: String
    var host: String
    var rule: String
    var policy: String
    var leaf: String
    var chain: [String]
    var upload: UInt64
    var download: UInt64
    var startUnixMs: Int64
    var endUnixMs: Int64?
    var active: Bool
}

struct LogRow: Identifiable, Equatable {
    var id: UInt64
    var unixMs: Int64
    var level: Malachi_V2_LogLevel
    var message: String
}

struct DiagnosticLine: Identifiable, Equatable {
    var id = UUID()
    var warning: Bool
    var code: String
    var path: String
    var line: UInt32?
    var message: String
}

struct InspectionSheet: Identifiable, Equatable {
    var id = UUID()
    var name: String
    var format: Malachi_V2_ProfileFormat
    var applicable: Bool
    var nodesOnly: Bool
    var diagnostics: [DiagnosticLine]
    var source: String
    var converted: String?
    var proxyCount: Int
    var groupCount: Int
    var ruleCount: Int
    var refresh: RefreshContext?
}

struct TrafficInfo: Equatable {
    var upload: UInt64 = 0
    var download: UInt64 = 0
    var uploadSpeed: UInt64 = 0
    var downloadSpeed: UInt64 = 0
    var rateSample: UInt64 = 0
}

struct RateSample: Identifiable, Equatable {
    var id: Int
    var upload: Double
    var download: Double
}

@MainActor
final class AppModel: ObservableObject {
    @Published var page: AppPage = .overview
    @Published var banner = ""
    @Published var busy = false
    @Published var testing = false
    @Published var listsStale = false
    @Published var running = false
    @Published var hasConfig = false
    @Published var mode: OutboundMode = .rule
    @Published var profileName = ""
    @Published var systemProxy: SystemProxyStatus = .off
    @Published var systemProxySupported = true
    @Published var coreVersion = ""
    @Published var logLevel: Malachi_V2_LogLevel = .info
    @Published var traffic = TrafficInfo()
    @Published var speeds: [RateSample] = []
    private var speedTick = 0
    @Published var configured = ListenInfo()
    @Published var active = ListenInfo()
    @Published var proxies: [ProxyRow] = []
    @Published var groups: [GroupRow] = []
    @Published var members: [String: [String]] = [:]
    @Published var rules: [RuleRow] = []
    @Published var warnings: [String] = []
    @Published var connections: [ConnectionRow] = []
    @Published var logs: [LogRow] = []
    @Published var profileFiles: [String] = []
    @Published var subscriptionURL = ""
    @Published var userAgent = "Malachi/0.3.0"
    @Published private(set) var managed: ManagedProfile?
    @Published private(set) var lastUpdate: Date?
    @Published var focusedGroup = ""
    @Published private(set) var testTarget = ""
    @Published private(set) var inspectedCount = 0
    @Published var startWhenReady = false
    @Published var showImporter = false
    @Published var inspection: InspectionSheet?
    @Published var connectionQuery = ""
    @Published var showConnectionHistory = false
    @Published var connectionsHaveMore = false
    @Published var ruleQuery = ""
    @Published var logsHaveMore = false
    @Published var httpDraft = ""
    @Published var socksDraft = ""
    @Published var mixedDraft = ""
    @Published var lanChoice: LanChoice = .inherit

    let bridge = MalachiBridge()
    var present: ((AppPage) -> Void)?
    private let store: ProfileStore
    private let defaults: UserDefaults
    private var activeListen: ListenPatch?
    private var nextRefreshAttempt = Date.distantPast
    private var groupLoadPending = false
    private var groupLoadAgain = false
    private var groupBuffer: [GroupRow] = []
    private var proxyIndex: [String: Int] = [:]
    private var livePending = false
    private var nextLiveID: UInt64?
    private var groupIndex: [String: GroupRow] = [:]
    private var reloadingProxies = false
    private var proxiesAgain = false
    private var queuedConnections: [UInt64: ConnectionRow] = [:]
    private var queuedLogs: [UInt64: LogRow] = [:]
    private var flushPending = false
    private var generation: UInt64 = 0
    private var revision: UInt64 = 0
    private var seenState = false
    private var nextSequence: UInt64 = 1
    private var resyncWanted = false
    private var pageLimit: UInt32 = 64
    private var activeYAML = ""
    private var pendingDelays: [String: (UInt64, UInt32?, String)] = [:]
    private var memberQueue: [String] = []
    private var membersInFlight = false
    private var connectionCursor: UInt64?
    private var logCursor: UInt64?

    var pageBinding: Binding<AppPage> {
        Binding(get: { self.page }, set: { self.selectPage($0) })
    }

    init(directory: URL? = nil, defaults: UserDefaults = .standard) {
        self.defaults = defaults
        let base = directory ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Malachi", isDirectory: true)
        store = ProfileStore(base: base)
        do { try store.prepare() } catch { banner = "配置文件夹不可写，应用后将无法保存。" }
        // Migrate the old preference into the current session only.
        subscriptionURL = defaults.string(forKey: "subscriptionURL") ?? ""
        defaults.removeObject(forKey: "subscriptionURL")
        if let agent = defaults.string(forKey: "userAgent"), !agent.isEmpty, agent != "Malachi/0.2.0" {
            userAgent = agent
        }
        startWhenReady = defaults.bool(forKey: "startWhenReady")
        reloadProfiles()
        bridge.onInbound = { [weak self] inbound in self?.accept(inbound) }
        bridge.onReady = { [weak self] in self?.handshake() }
        bridge.onFault = { [weak self] message in
            self?.busy = false
            self?.testing = false
            self?.livePending = false
            self?.groupLoadPending = false
            self?.membersInFlight = false
            self?.resyncWanted = false
            self?.banner = message
        }
        Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(30))
                guard let self else { break }
                self.refreshIfDue()
            }
        }
        bridge.open(dataDirectory: base.path)
    }

    func saveStartupPreference() {
        defaults.set(startWhenReady, forKey: "startWhenReady")
    }

    func shutdown() {
        bridge.shutdownBlocking()
    }

    func selectPage(_ next: AppPage) {
        page = next
        publishEvents()
        if next == .connections { loadConnections(reset: true) }
        if next == .logs { loadLogs(reset: true) }
    }

    func toggleRunning() {
        guard !busy else { return }
        busy = true
        bridge.submit(running ? .stop : .start, ifGeneration: nil, kind: running ? .stop : .start)
    }

    func setMode(_ next: OutboundMode) {
        bridge.submit(.setMode(next.proto), ifGeneration: seenGeneration, kind: .mode)
    }

    func select(group: String, proxy: String) {
        bridge.submit(.select(group: group, proxy: proxy), ifGeneration: seenGeneration, kind: .select)
    }

    func test(_ name: String) {
        guard !testing, hasConfig, !busy else { return }
        testTarget = name
        inspectedCount = 0
        testing = true
        sendProbe(target: name, offset: 0)
    }

    func closeConnection(_ id: UInt64) {
        bridge.submit(.close(id), ifGeneration: nil, kind: .close)
    }

    func setSystemProxy(_ enabled: Bool) {
        guard systemProxySupported else {
            banner = "当前系统不支持修改系统代理"
            return
        }
        busy = true
        bridge.submit(.systemProxy(enabled), ifGeneration: nil, kind: .systemProxy)
    }

    func setLogLevel(_ level: Malachi_V2_LogLevel) {
        bridge.submit(.logLevel(level), ifGeneration: nil, kind: .logLevel)
    }

    func importFile(_ text: String, name: String) {
        beginInspect(text, name: name, nodesOnly: false)
    }

    func useBundled(resource: String, ext: String, name: String) {
        guard let url = Bundle.main.url(forResource: resource, withExtension: ext, subdirectory: "examples"),
              let text = try? String(contentsOf: url, encoding: .utf8) else {
            banner = "找不到内置示例"
            return
        }
        beginInspect(text, name: name, nodesOnly: false)
    }

    func inspectNodesOnly() {
        guard let sheet = inspection else { return }
        beginInspect(sheet.source, name: sheet.name, nodesOnly: true)
    }

    func applyInspection() {
        guard let sheet = inspection, sheet.applicable, !busy else { return }
        inspection = nil
        if let ctx = sheet.refresh, !isCurrent(ctx) { banner = "配置已切换，已丢弃旧的订阅响应。"; return }
        let file = sheet.refresh?.file ?? profileFileName(sheet.name, converted: sheet.converted != nil)
        let text = managedYAML(sheet.converted, source: sheet.source, nodesOnly: sheet.nodesOnly)
        commit(text, name: file, startAfter: false, save: true)
    }

    private func managedYAML(_ converted: String?, source: String, nodesOnly: Bool) -> String {
        guard let converted else { return source }
        guard !nodesOnly, let header = ManagedProfile(source) else { return converted }
        return header.wrapping(converted)
    }

    func activateProfile(_ name: String) {
        guard !busy, let text = loadProfile(name) else { return }
        commit(text, name: name, startAfter: false, save: false)
    }

    func fetchSubscription() {
        guard !busy else { return }
        let url = subscriptionURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard url.lowercased().hasPrefix("https://") else {
            banner = "订阅只接受 HTTPS 地址"
            return
        }
        defaults.set(userAgent, forKey: "userAgent")
        busy = true
        bridge.submit(.fetch(url: url, userAgent: userAgent), ifGeneration: nil, kind: .fetch(file: profileName(from: url), refresh: nil))
    }

    func setAutomaticRefresh(_ enabled: Bool) {
        guard let managed, !managed.strict else { return }
        let now = Date()
        do {
            try store.setSchedule(profileName, source: enabled ? managed : nil, date: now)
            lastUpdate = enabled ? now : nil
            nextRefreshAttempt = .distantPast
        } catch { banner = "无法保存自动更新设置。" }
    }

    private func refreshIfDue() {
        guard let managed, let lastUpdate, !managed.strict,
              Date().timeIntervalSince(lastUpdate) >= Double(managed.interval),
              Date() >= nextRefreshAttempt, !showImporter else { return }
        refreshManaged(automatic: true)
    }

    func refreshManaged(automatic: Bool = false) {
        guard !busy, inspection == nil, let managed, !automatic || lastUpdate != nil else { return }
        let context = RefreshContext(file: profileName, generation: generation, source: managed, automatic: automatic)
        nextRefreshAttempt = Date().addingTimeInterval(300)
        busy = true
        bridge.submit(.fetch(url: managed.url, userAgent: userAgent), ifGeneration: generation,
                      kind: .fetch(file: profileName, refresh: context))
    }

    private func isCurrent(_ context: RefreshContext) -> Bool {
        context.file == profileName && context.generation == generation && context.source == managed
            && (!context.automatic || lastUpdate != nil)
    }

    func applyListen() {
        guard hasConfig, !activeYAML.isEmpty else {
            banner = "请先导入配置"
            return
        }
        let listen: ListenPatch
        do {
            listen = try listenPatch()
        } catch {
            banner = error.localizedDescription
            return
        }
        busy = true
        bridge.submit(
            .apply(yaml: activeYAML, name: profileName, listen: listen),
            ifGeneration: seenGeneration,
            kind: .apply(name: profileName, text: activeYAML, startAfter: false, listen: listen, save: false)
        )
    }

    func setAllowLan(_ enabled: Bool) {
        guard hasConfig, !activeYAML.isEmpty else {
            banner = "请先导入配置"
            return
        }
        var listen = activeListen ?? ListenPatch()
        listen.allowLan = enabled
        busy = true
        bridge.submit(
            .apply(
                yaml: activeYAML,
                name: profileName,
                listen: listen
            ),
            ifGeneration: seenGeneration,
            kind: .apply(name: profileName, text: activeYAML, startAfter: false, listen: listen, save: false)
        )
    }

    func configDirectory() -> URL {
        store.directory
    }

    func loadMoreConnections() {
        guard connectionsHaveMore else { return }
        requestPage(.connections, offset: 0, before: connectionCursor, group: "", activeOnly: !showConnectionHistory, replace: false)
    }

    func loadMoreLogs() {
        guard logsHaveMore else { return }
        requestPage(.logs, offset: 0, before: logCursor, group: "", activeOnly: false, replace: false)
    }

    func refreshHistory() {
        loadConnections(reset: true)
    }

    private func handshake() {
        bridge.submit(.hello, ifGeneration: nil, kind: .hello)
    }

    private func beginInspect(_ text: String, name: String, nodesOnly: Bool, refresh: RefreshContext? = nil) {
        guard !busy else { return }
        busy = true
        bridge.submit(
            .inspect(text: text, format: .auto, nodesOnly: nodesOnly),
            ifGeneration: nil,
            kind: .inspect(name: name, source: text, nodesOnly: nodesOnly, refresh: refresh)
        )
    }

    private func commit(_ text: String, name: String, startAfter: Bool, save: Bool) {
        guard !busy else { return }
        let listen = name == profileName ? activeListen : nil
        busy = true
        bridge.submit(
            .apply(yaml: text, name: name, listen: listen),
            ifGeneration: seenGeneration,
            kind: .apply(name: name, text: text, startAfter: startAfter, listen: listen, save: save)
        )
    }

    private func sendProbe(target: String, offset: UInt32) {
        bridge.submit(
            .probe(target: target, url: "", timeoutMs: 5000, offset: offset, limit: pageLimit),
            ifGeneration: seenGeneration,
            kind: .probe(target: target, url: "", timeoutMs: 5000)
        )
    }

    private var seenGeneration: UInt64 { hasConfig ? generation : 0 }

    private func accept(_ inbound: Inbound) {
        let batch = inbound.batch
        if batch.droppedEvents > 0 { markStale() }
        for event in batch.events {
            if event.sequence != nextSequence { markStale() }
            if event.sequence >= nextSequence { nextSequence = event.sequence + 1 }
            apply(event)
        }
        if batch.hasTraffic { merge(batch.traffic) }
        for reply in batch.replies {
            let kind = inbound.kinds[reply.requestID]
            apply(reply, kind: kind)
        }
    }

    private func apply(_ event: Malachi_V2_Event) {
        switch event.body {
        case .state(let state):
            apply(state)
        case .connection(let row):
            merge(row)
        case .log(let row):
            merge(row)
        case .delay(let sample):
            guard event.generation == generation else { return }
            mergeDelay(name: sample.name, sample: sample.sampleID, ms: sample.hasDelayMs ? sample.delayMs : nil, error: sample.error)
        case .groupsChanged:
            guard event.generation == generation else { return }
            refreshGroups()
        case nil:
            break
        }
    }

    private func apply(_ reply: Malachi_V2_Reply, kind: RequestKind?) {
        switch reply.body {
        case .hello(let hello):
            guard hello.protocolMajor == 2 else {
                banner = "内核协议版本不是 2"
                return
            }
            coreVersion = hello.coreVersion
            systemProxySupported = hello.systemProxySupported
            let limit = hello.maxPageSize == 0 ? 32 : hello.maxPageSize
            pageLimit = min(64, limit)
            publishEvents()
            if defaults.string(forKey: "activeProfile") == nil {
                bridge.submit(.getState, ifGeneration: nil, kind: .state(resync: false))
            } else {
                restoreProfile()
            }
        case .state(let state):
            apply(state)
            switch kind {
            case .start, .stop, .systemProxy, .apply: busy = false
            default: break
            }
            if case .apply(let name, let text, let startAfter, let listen, let save) = kind, state.generation == generation {
                activeListen = listen
                lanChoice = listen?.allowLan.map { $0 ? .on : .off } ?? .inherit
                httpDraft = listen?.http.map(String.init) ?? ""
                socksDraft = listen?.socks.map(String.init) ?? ""
                mixedDraft = listen?.mixed.map(String.init) ?? ""
                rememberApplied(text, name: name, save: save)
                if startAfter {
                    busy = true
                    bridge.submit(.start, ifGeneration: nil, kind: .start)
                }
            }
            if case .state(let resync) = kind, resync {
                resyncWanted = false
                listsStale = false
                refreshProxies()
                refreshGroups()
                if page == .connections || page == .overview { queuedConnections.removeAll(); loadConnections(reset: true) }
                if page == .logs { loadLogs(reset: true) }
            }
            if case .select = kind {
                refreshGroups()
            }
        case .inspection(let result):
            busy = false
            guard case .inspect(let name, let source, let nodesOnly, let refresh) = kind else { return }
            if let ctx = refresh {
                guard isCurrent(ctx) else { return }
                if ctx.automatic {
                    guard result.applicable, result.format == .surge, result.hasYaml,
                          ManagedProfile(source) == ctx.source,
                          result.diagnostics.allSatisfy({ $0.severity == .warning &&
                              ($0.code != "CONFIG_WARNING" || warnings.contains($0.message)) })
                    else { banner = "托管配置发生变化或校验失败，保留当前配置。请手动更新并检查。"; return }
                    let yaml = managedYAML(result.yaml, source: source, nodesOnly: false)
                    commit(yaml, name: name, startAfter: false, save: true)
                    return
                }
            }
            present(result, name: name, source: source, nodesOnly: nodesOnly, refresh: refresh)
        case .page(let page):
            take(page, kind: kind, generation: reply.generation)
        case .probe(let result):
            guard reply.generation == generation else {
                testing = false
                return
            }
            inspectedCount += result.samples.count
            for sample in result.samples {
                mergeDelay(name: sample.name, sample: sample.sampleID, ms: sample.hasDelayMs ? sample.delayMs : nil, error: sample.error)
            }
            if result.hasNextOffset, case .probe(let target, let url, let timeout) = kind {
                bridge.submit(
                    .probe(target: target, url: url, timeoutMs: timeout, offset: result.nextOffset, limit: pageLimit),
                    ifGeneration: seenGeneration,
                    kind: kind ?? .probe(target: target, url: url, timeoutMs: timeout)
                )
            } else {
                testing = false
            }
        case .fetched(let fetched):
            busy = false
            guard case .fetch(let file, let refresh) = kind else { return }
            if let ctx = refresh, !isCurrent(ctx) { return }
            beginInspect(fetched.text, name: file, nodesOnly: false, refresh: refresh)
        case .ack:
            break
        case .failure(let failure):
            switch kind {
            case .probe: testing = false
            case .live: livePending = false
            case .page(let section, _, _):
                if section == .groups { groupLoadPending = false }
                if section == .members { membersInFlight = false }
                if section == .proxies { reloadingProxies = false }
            case .state: resyncWanted = false
            case .start, .stop, .systemProxy, .apply, .fetch, .inspect: busy = false
            default: break
            }
            if failure.hasState { apply(failure.state) }
            banner = redact("\(failureTitle(failure.code))：\(failure.message)")
            if failure.code == .conflict { markStale() }
        case nil:
            busy = false
        }
    }

    private func present(_ result: Malachi_V2_InspectResult, name: String, source: String, nodesOnly: Bool, refresh: RefreshContext?) {
        let lines = result.diagnostics.map { item in
            DiagnosticLine(
                warning: item.severity == .warning,
                code: item.code,
                path: item.path,
                line: item.hasLine ? item.line : nil,
                message: item.message
            )
        }
        let sheet = InspectionSheet(
            name: name,
            format: result.format,
            applicable: result.applicable,
            nodesOnly: nodesOnly,
            diagnostics: lines,
            source: source,
            converted: result.hasYaml ? result.yaml : nil,
            proxyCount: Int(result.proxyCount),
            groupCount: Int(result.groupCount),
            ruleCount: Int(result.ruleCount),
            refresh: refresh
        )
        inspection = sheet
    }

    private func apply(_ state: Malachi_V2_State) {
        let newer = !seenState || state.revision > revision
        if newer {
            let previous = generation
            seenState = true
            revision = state.revision
            if running && !state.running {
                nextLiveID = nil
                queuedConnections = queuedConnections.filter { !$0.value.active }
                scheduleFlush()
            }
            running = state.running
            mode = OutboundMode(state.mode)
            profileName = state.profileName
            systemProxy = SystemProxyStatus(state.systemProxy)
            logLevel = state.logLevel
            hasConfig = state.hasConfig_p
            if state.hasConfiguredListen { configured = ListenInfo(state.configuredListen) }
            active = state.hasActiveListen ? ListenInfo(state.activeListen) : ListenInfo()
            if state.generation != previous {
                generation = state.generation
                pendingDelays.removeAll()
                if state.generation == 0 {
                    clearCatalog()
                } else {
                    reloadCatalog()
                }
            }
        }
        if state.hasTraffic { merge(state.traffic) }
        if state.systemProxy == .restorePending {
            banner = "系统代理还没恢复。可以再试一次关闭系统代理。"
        }
    }

    private func take(_ page: Malachi_V2_Page, kind: RequestKind?, generation replyGeneration: UInt64) {
        let section = page.section
        let configSection: Set<Malachi_V2_Section> = [.proxies, .groups, .members, .rules, .warnings]
        if configSection.contains(section), hasConfig, replyGeneration != generation { return }
        let replace = if case .page(_, let flag, _) = kind { flag } else { true }
        switch section {
        case .proxies:
            if replace {
                proxies = []
                proxyIndex.removeAll(keepingCapacity: true)
            }
            var added: [ProxyRow] = []
            for item in page.proxies where proxyIndex[item.name] == nil {
                proxyIndex[item.name] = proxies.count + added.count
                added.append(makeProxy(item))
            }
            proxies.append(contentsOf: added)
            if page.hasNextOffset {
                requestPage(.proxies, offset: page.nextOffset, before: nil, group: "", activeOnly: false, replace: false)
            } else {
                reloadingProxies = false
                if proxiesAgain { proxiesAgain = false; refreshProxies() }
            }
        case .groups:
            if replace { groupBuffer.removeAll(keepingCapacity: true) }
            groupBuffer.append(contentsOf: page.groups.map {
                GroupRow(name: $0.name, kind: $0.kind, now: $0.now, memberCount: Int($0.memberCount))
            })
            if page.hasNextOffset {
                requestPage(.groups, offset: page.nextOffset, before: nil, group: "", activeOnly: false, replace: false)
            } else {
                groupLoadPending = false
                groupIndex = Dictionary(groupBuffer.map { ($0.name, $0) }, uniquingKeysWith: { _, new in new })
                if groups != groupBuffer { groups = groupBuffer }
                if !membersInFlight {
                    // Selecting a member never changes the member list of this generation.
                    memberQueue = groups.filter { members[$0.name]?.count != $0.memberCount }.map(\.name)
                    pumpMembers()
                }
                if groupLoadAgain { groupLoadAgain = false; refreshGroups() }
            }
        case .members:
            let name = page.group
            var list = replace ? [] : (members[name] ?? [])
            list.append(contentsOf: page.members)
            members[name] = list
            if page.hasNextOffset {
                requestPage(.members, offset: page.nextOffset, before: nil, group: name, activeOnly: false, replace: false)
            } else {
                membersInFlight = false
                pumpMembers()
            }
        case .rules:
            if replace { rules = [] }
            let start = rules.count
            rules.append(contentsOf: page.rules.enumerated().map { index, item in
                RuleRow(id: start + index, type: item.type, payload: item.payload, target: item.target, text: item.text)
            })
            if page.hasNextOffset {
                requestPage(.rules, offset: page.nextOffset, before: nil, group: "", activeOnly: false, replace: false)
            }
        case .warnings:
            if replace { warnings = [] }
            warnings.append(contentsOf: page.warnings)
            if page.hasNextOffset {
                requestPage(.warnings, offset: page.nextOffset, before: nil, group: "", activeOnly: false, replace: false)
            }
        case .connections:
            if case .live = kind {
                livePending = false
                nextLiveID = page.hasNextBeforeID ? page.nextBeforeID : nil
                for row in page.connections { merge(row) }
                return
            }
            if replace {
                // Retain active rows observed between the request and the response.
                queuedConnections = queuedConnections.filter { $0.value.active }
                scheduleFlush()
            }
            for row in page.connections { merge(row) }
            connectionsHaveMore = page.hasNextBeforeID
            connectionCursor = page.hasNextBeforeID ? page.nextBeforeID : nil
        case .logs:
            if replace { queuedLogs.removeAll(keepingCapacity: true); scheduleFlush() }
            for row in page.logs { merge(row) }
            logsHaveMore = page.hasNextBeforeID
            logCursor = page.hasNextBeforeID ? page.nextBeforeID : nil
        default:
            break
        }
    }

    func proxy(named name: String) -> ProxyRow? {
        guard let index = proxyIndex[name], proxies.indices.contains(index) else { return nil }
        return proxies[index]
    }

    func group(named name: String) -> GroupRow? { groupIndex[name] }

    func policyPath(_ name: String) -> [String] {
        var path = [name]
        while let current = path.last, let group = groupIndex[current], !group.now.isEmpty,
              group.kind != "load-balance", !path.contains(group.now), path.count <= 16 {
            path.append(group.now)
        }
        return path
    }

    func showPolicy(_ name: String) {
        focusedGroup = name
        selectPage(.policies)
    }

    private func makeProxy(_ item: Malachi_V2_ProxyView) -> ProxyRow {
        var row = ProxyRow(
            name: item.name,
            kind: item.kind,
            server: item.server,
            port: item.port,
            udp: item.udp,
            delayMs: item.hasDelayMs ? item.delayMs : nil,
            delaySample: item.hasDelaySampleID ? item.delaySampleID : 0,
            error: item.error
        )
        if let pending = pendingDelays[row.name], pending.0 >= row.delaySample {
            row.delaySample = pending.0
            row.delayMs = pending.1
            row.error = pending.2
        }
        return row
    }

    private func mergeDelay(name: String, sample: UInt64, ms: UInt32?, error: String) {
        guard sample > (pendingDelays[name]?.0 ?? 0) else { return }
        pendingDelays[name] = (sample, ms, error)
        if let index = proxyIndex[name], proxies.indices.contains(index), sample > proxies[index].delaySample {
            var updated = proxies[index]
            updated.delaySample = sample
            updated.delayMs = ms
            updated.error = error
            proxies[index] = updated
        }
    }

    private func merge(_ row: Malachi_V2_ConnectionView) {
        let incoming = ConnectionRow(
            id: row.id,
            revision: row.revision,
            generation: row.generation,
            network: row.network,
            source: row.source,
            destination: row.destination,
            host: row.host,
            rule: row.rule,
            policy: row.policy,
            leaf: row.leaf,
            chain: row.chain,
            upload: row.upload,
            download: row.download,
            startUnixMs: row.startUnixMs,
            endUnixMs: row.hasEndUnixMs ? row.endUnixMs : nil,
            active: row.active
        )
        var next = incoming
        if let current = queuedConnections[row.id] {
            if current.revision > incoming.revision { next = current }
            next.upload = max(incoming.upload, current.upload)
            next.download = max(incoming.download, current.download)
            if current == next { return }
        }
        queuedConnections[row.id] = next
        if queuedConnections.count > 2200 { flushLists() } else { scheduleFlush() }
    }

    private func merge(_ row: Malachi_V2_LogView) {
        guard queuedLogs[row.id] == nil else { return }
        queuedLogs[row.id] = LogRow(id: row.id, unixMs: row.unixMs, level: row.level, message: redact(row.message))
        if queuedLogs.count > 1200 { flushLists() } else { scheduleFlush() }
    }

    // Coalesce a burst into one sorted publication. Control replies are never delayed.
    private func scheduleFlush() {
        guard !flushPending else { return }
        flushPending = true
        Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(100))
            self?.flushPending = false
            self?.flushLists()
        }
    }

    private func flushLists() {
        var closed = 0
        let ordered = queuedConnections.values.sorted { $0.id > $1.id }.filter { row in
            if row.active { return true }
            closed += 1
            if closed <= 400 { return true }
            queuedConnections.removeValue(forKey: row.id)
            return false
        }
        if connections != ordered { connections = ordered }
        if page == .logs {
            let recent = queuedLogs.values.sorted { $0.id > $1.id }
            for row in recent.dropFirst(1000) { queuedLogs.removeValue(forKey: row.id) }
            let rows = Array(recent.prefix(1000))
            if logs != rows { logs = rows }
        }
    }

    private func sampleConnections() {
        guard running, !busy, !livePending, page == .connections || page == .overview else { return }
        livePending = true
        var request = Malachi_V2_PageRequest()
        request.section = .connections
        request.limit = pageLimit
        request.activeOnly = true
        if let nextLiveID { request.beforeID = nextLiveID }
        bridge.submit(.page(request), ifGeneration: nil, kind: .live)
    }

    private func merge(_ sample: Malachi_V2_Traffic) {
        var next = traffic
        next.upload = max(next.upload, sample.uploadTotal)
        next.download = max(next.download, sample.downloadTotal)
        if sample.rateSampleID > traffic.rateSample {
            next.rateSample = sample.rateSampleID
            next.uploadSpeed = sample.uploadBytesPerSecond
            next.downloadSpeed = sample.downloadBytesPerSecond
            sampleConnections()
            speedTick += 1
            speeds.append(RateSample(
                id: speedTick,
                upload: Double(sample.uploadBytesPerSecond),
                download: Double(sample.downloadBytesPerSecond)
            ))
            if speeds.count > 60 { speeds.removeFirst(speeds.count - 60) }
        }
        if next != traffic { traffic = next }
    }

    private func refreshGroups() {
        guard hasConfig else { return }
        if groupLoadPending { groupLoadAgain = true; return }
        groupLoadPending = true
        requestPage(.groups, offset: 0, before: nil, group: "", activeOnly: false, replace: true)
    }

    private func refreshProxies() {
        guard hasConfig else { return }
        if reloadingProxies { proxiesAgain = true; return }
        reloadingProxies = true
        requestPage(.proxies, offset: 0, before: nil, group: "", activeOnly: false, replace: true)
    }

    private func reloadCatalog() {
        clearCatalog()
        refreshProxies()
        refreshGroups()
        for section: Malachi_V2_Section in [.rules, .warnings] {
            requestPage(section, offset: 0, before: nil, group: "", activeOnly: false, replace: true)
        }
    }

    private func clearCatalog() {
        proxyIndex.removeAll()
        groupIndex.removeAll()
        groupBuffer.removeAll()
        membersInFlight = false
        groupLoadPending = false
        groupLoadAgain = false
        reloadingProxies = false
        proxiesAgain = false
        proxies = []
        groups = []
        rules = []
        warnings = []
        members = [:]
        memberQueue = []
    }

    private func pumpMembers() {
        guard !membersInFlight, !memberQueue.isEmpty else { return }
        let name = memberQueue.removeFirst()
        membersInFlight = true
        requestPage(.members, offset: 0, before: nil, group: name, activeOnly: false, replace: true)
    }

    private func loadConnections(reset: Bool) {
        if reset { connectionCursor = nil }
        requestPage(.connections, offset: 0, before: nil, group: "", activeOnly: !showConnectionHistory, replace: true)
    }

    private func loadLogs(reset: Bool) {
        if reset { logCursor = nil }
        requestPage(.logs, offset: 0, before: nil, group: "", activeOnly: false, replace: true)
    }

    private func requestPage(
        _ section: Malachi_V2_Section,
        offset: UInt32,
        before: UInt64?,
        group: String,
        activeOnly: Bool,
        replace: Bool
    ) {
        var request = Malachi_V2_PageRequest()
        request.section = section
        request.limit = pageLimit
        request.offset = offset
        request.group = group
        request.activeOnly = activeOnly
        if let before { request.beforeID = before }
        let config: Set<Malachi_V2_Section> = [.proxies, .groups, .members, .rules, .warnings]
        let generation = config.contains(section) ? seenGeneration : nil
        bridge.submit(.page(request), ifGeneration: generation, kind: .page(section: section, replace: replace, group: group))
    }

    private func publishEvents() {
        var filter = Malachi_V2_EventFilter()
        filter.traffic = true
        filter.connections = true
        filter.logs = page == .logs
        filter.delays = true
        bridge.submit(.events(filter), ifGeneration: nil, kind: .events)
    }

    private func markStale() {
        listsStale = true
        guard !resyncWanted else { return }
        resyncWanted = true
        bridge.submit(.getState, ifGeneration: nil, kind: .state(resync: true))
    }

    private func restoreProfile() {
        guard let name = defaults.string(forKey: "activeProfile"),
              let text = loadProfile(name) else { return }
        commit(text, name: name, startAfter: startWhenReady, save: false)
    }

    private func rememberApplied(_ text: String, name: String, save: Bool) {
        // Only a successful Apply reply is allowed to advance the active text.
        activeYAML = text
        profileName = name
        managed = ManagedProfile(text)
        lastUpdate = nil
        do {
            if save { try store.save(text, as: name) }
            if let managed, let last = store.lastUpdate(name, source: managed) {
                let when = save ? Date() : last
                if save { try store.setSchedule(name, source: managed, date: when) }
                lastUpdate = when
            } else if save {
                try store.setSchedule(name, source: nil)
            }
            defaults.set(name, forKey: "activeProfile")
            nextRefreshAttempt = .distantPast
            reloadProfiles()
            if systemProxy != .restorePending { banner = "" }
        } catch {
            banner = "配置已在内核生效，但未能保存配置或更新计划。请检查配置目录的写入权限。"
        }
    }

    private func listenPatch() throws -> ListenPatch {
        func port(_ text: String, name: String) throws -> UInt32? {
            let trimmed = text.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { return nil }
            guard let value = UInt32(trimmed), value <= 65535 else {
                throw NSError(domain: "Malachi", code: 1, userInfo: [NSLocalizedDescriptionKey: "\(name)端口要留空，或填写 0 到 65535"])
            }
            return value
        }
        let lan: Bool?
        switch lanChoice {
        case .inherit: lan = nil
        case .off: lan = false
        case .on: lan = true
        }
        return ListenPatch(
            http: try port(httpDraft, name: "HTTP"),
            socks: try port(socksDraft, name: "SOCKS"),
            mixed: try port(mixedDraft, name: "混合"),
            allowLan: lan
        )
    }

    private func reloadProfiles() { profileFiles = store.files() }

    private func loadProfile(_ name: String) -> String? {
        do { return try store.load(name) }
        catch { banner = "无法读取配置文件，请重新导入。"; return nil }
    }

    private func profileFileName(_ name: String, converted: Bool) -> String {
        var file = name.isEmpty ? "未命名" : (name as NSString).lastPathComponent
        if converted {
            file = (file as NSString).deletingPathExtension
        }
        if !file.hasSuffix(".yaml"), !file.hasSuffix(".yml") { file += ".yaml" }
        return file.hasPrefix(".") || file.utf8.count > 255 ? "导入-\(UUID().uuidString.prefix(8)).yaml" : file
    }

    private func profileName(from url: String) -> String {
        let host = URL(string: url)?.host ?? "订阅"
        return "\(host).yaml"
    }

    private func redact(_ text: String) -> String {
        let secret = subscriptionURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard secret.count > 8 else { return text }
        return text.replacingOccurrences(of: secret, with: "订阅地址")
    }

    private func failureTitle(_ code: Malachi_V2_Failure.Code) -> String {
        switch code {
        case .invalidArgument: "参数无效"
        case .configInvalid: "配置无效"
        case .failedPrecondition: "当前不能执行"
        case .bindFailed: "端口绑定失败"
        case .notFound: "没有找到"
        case .conflict: "配置已更新"
        case .network: "网络失败"
        case .busy: "内核正忙"
        case .unsupported: "不支持"
        case .systemProxy: "系统代理失败"
        case .tooLarge: "内容过大"
        case .internal: "内核内部错误"
        default: "失败"
        }
    }
}

extension ListenInfo {
    init(_ view: Malachi_V2_ListenView) {
        http = view.httpPort
        socks = view.socksPort
        mixed = view.mixedPort
        allowLan = view.allowLan
        bind = view.bind
        dns = view.hasDnsListen && !view.dnsListen.isEmpty ? view.dnsListen : nil
    }
}

func formatBytes(_ value: UInt64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"]
    var amount = Double(value)
    var index = 0
    while amount >= 1024, index < units.count - 1 {
        amount /= 1024
        index += 1
    }
    if index == 0 { return "\(value) \(units[index])" }
    return String(format: "%.1f %@", amount, units[index])
}

func formatRate(_ value: UInt64) -> String {
    formatBytes(value) + "/s"
}

func shortRate(_ value: UInt64) -> String {
    let units = ["B", "K", "M", "G"]
    var amount = Double(value)
    var index = 0
    while amount >= 1024, index < units.count - 1 {
        amount /= 1024
        index += 1
    }
    if index == 0 { return "\(value)\(units[index])" }
    return String(format: "%.0f%@", amount, units[index])
}

func kindTitle(_ kind: String) -> String {
    switch kind {
    case "select": "手动选择"
    case "url-test": "自动测速"
    case "fallback": "故障转移"
    case "load-balance": "负载均衡"
    case "shadowsocks": "Shadowsocks"
    case "trojan": "Trojan"
    case "vless": "VLESS"
    case "anytls": "AnyTLS"
    case "http": "HTTP"
    case "socks5": "SOCKS5"
    case "direct": "直连"
    case "reject": "拒绝"
    default: kind
    }
}

func portLabel(_ value: UInt32) -> String {
    value == 0 ? "关闭" : String(value)
}

func logTitle(_ level: Malachi_V2_LogLevel) -> String {
    switch level {
    case .debug: "调试"
    case .info: "信息"
    case .warning: "警告"
    case .error: "错误"
    case .silent: "静默"
    default: "信息"
    }
}

func formatWhen(_ unixMs: Int64) -> String {
    Date(timeIntervalSince1970: Double(unixMs) / 1000).formatted(date: .omitted, time: .standard)
}
