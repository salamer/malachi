import Foundation
import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    @Published var snapshot = AppSnapshot()
    @Published var banner = ""
    @Published var busy = false
    @Published var testing = false
    @Published var selectedPage: Page = .overview
    @Published var speeds: [Double] = Array(repeating: 0, count: 60)
    @Published var subscriptionURL = ""
    @Published var userAgent = "Malachi/0.1.0"
    @Published var httpPort = ""
    @Published var socksPort = ""
    @Published var mixedPort = ""
    @Published var allowLan = false
    @Published var activeYAML = ""
    @Published var profileFiles: [String] = []
    @Published var connectionQuery = ""
    @Published var showConnectionHistory = false
    @Published var ruleQuery = ""
    @Published var logLevelFilter = "all"
    @Published var showImporter = false

    let bridge = MalachiBridge()
    private let supportURL: URL
    private var seenLogs = Set<UInt64>()

    enum Page: String, CaseIterable, Identifiable {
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

    init() {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Malachi", isDirectory: true)
        supportURL = base
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        try? FileManager.default.createDirectory(at: base.appendingPathComponent("profiles"), withIntermediateDirectories: true)
        bridge.onEvent = { [weak self] event in
            Task { @MainActor in self?.ingest(event) }
        }
        bridge.start(dataDirectory: base.path)
        reloadProfiles()
        if let saved = UserDefaults.standard.string(forKey: "activeProfile"),
           let yaml = loadProfile(saved) {
            activeYAML = yaml
            bridge.submit(.apply(yaml: yaml, profile: saved, listen: nil))
        }
    }

    func ingest(_ event: ServerEvent) {
        switch event {
        case .result(_, let ok, let message, let snapshot, _):
            busy = false
            testing = false
            if let snapshot { apply(snapshot) }
            if !ok { banner = message }
            else if !message.isEmpty { banner = "" }
        case .snapshot(let snapshot), .eventSnapshot(let snapshot):
            apply(snapshot)
        case .eventTraffic(let traffic):
            snapshot.traffic = traffic
            pushSpeed(traffic)
        case .eventConnection(let connection):
            if let index = snapshot.connections.firstIndex(where: { $0.id == connection.id }) {
                snapshot.connections[index] = connection
            } else {
                snapshot.connections.insert(connection, at: 0)
            }
        case .eventLog(let log):
            appendLog(log)
        case .eventDelay(let delay):
            if let index = snapshot.proxies.firstIndex(where: { $0.name == delay.name }) {
                snapshot.proxies[index].delayMs = delay.delayMs
                snapshot.proxies[index].hasDelay = delay.ok
                snapshot.proxies[index].error = delay.error
            }
        case .subscription(_, let ok, let message, let yaml):
            busy = false
            if ok {
                let name = profileName(from: subscriptionURL)
                saveProfile(name, yaml: yaml)
                activeYAML = yaml
                UserDefaults.standard.set(name, forKey: "activeProfile")
                bridge.submit(.apply(yaml: yaml, profile: name, listen: currentListen()))
                banner = ""
            } else {
                banner = message
            }
        }
    }

    func toggleRunning() {
        busy = true
        bridge.submit(snapshot.running ? .stop : .start)
    }

    func setMode(_ mode: String) {
        bridge.submit(.setMode(mode))
    }

    func select(group: String, proxy: String) {
        bridge.submit(.select(group: group, proxy: proxy))
    }

    func test(_ name: String) {
        testing = true
        bridge.submit(.testDelay(name: name, url: "", timeoutMs: 5000))
    }

    func close(_ id: UInt64) {
        bridge.submit(.close(id))
    }

    func setSystemProxy(_ enabled: Bool) {
        busy = true
        bridge.submit(.systemProxy(enabled))
    }

    func importYAML(_ text: String, name: String) {
        activeYAML = text
        saveProfile(name, yaml: text)
        UserDefaults.standard.set(name, forKey: "activeProfile")
        busy = true
        bridge.submit(.validate(text))
        bridge.submit(.apply(yaml: text, profile: name, listen: nil))
    }

    func fetchSubscription() {
        let url = subscriptionURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !url.isEmpty else {
            banner = "请先填写订阅地址"
            return
        }
        busy = true
        bridge.submit(.fetch(url: url, userAgent: userAgent))
    }

    func activateProfile(_ name: String) {
        guard let yaml = loadProfile(name) else { return }
        activeYAML = yaml
        UserDefaults.standard.set(name, forKey: "activeProfile")
        busy = true
        bridge.submit(.apply(yaml: yaml, profile: name, listen: nil))
    }

    func applyListen() {
        guard !activeYAML.isEmpty else {
            banner = "请先导入配置"
            return
        }
        busy = true
        bridge.submit(.apply(
            yaml: activeYAML,
            profile: snapshot.profileName,
            listen: currentListen()
        ))
    }

    func useBundledExample() {
        guard let url = Bundle.main.url(forResource: "config", withExtension: "yaml", subdirectory: "examples"),
              let text = try? String(contentsOf: url, encoding: .utf8) else {
            banner = "找不到内置示例配置"
            return
        }
        importYAML(text, name: "示例配置.yaml")
    }

    private func apply(_ incoming: AppSnapshot) {
        for log in incoming.logs { seenLogs.insert(log.id) }
        snapshot = incoming
        httpPort = incoming.listen.httpPort == 0 ? "" : String(incoming.listen.httpPort)
        socksPort = incoming.listen.socksPort == 0 ? "" : String(incoming.listen.socksPort)
        mixedPort = incoming.listen.mixedPort == 0 ? "" : String(incoming.listen.mixedPort)
        allowLan = incoming.listen.allowLan
        pushSpeed(incoming.traffic)
    }

    private func appendLog(_ log: LogState) {
        guard seenLogs.insert(log.id).inserted else { return }
        snapshot.logs.append(log)
        if snapshot.logs.count > 1000 {
            snapshot.logs.removeFirst(snapshot.logs.count - 1000)
        }
    }

    private func pushSpeed(_ traffic: TrafficState) {
        let mbps = Double(traffic.downloadSpeed + traffic.uploadSpeed)
        speeds.append(mbps)
        if speeds.count > 60 { speeds.removeFirst(speeds.count - 60) }
    }

    private func currentListen() -> ClientCommand.ListenPatch {
        ClientCommand.ListenPatch(
            http: UInt32(httpPort) ?? 0,
            socks: UInt32(socksPort) ?? 0,
            mixed: UInt32(mixedPort) ?? 0,
            allowLan: allowLan
        )
    }

    private func profilesURL() -> URL {
        supportURL.appendingPathComponent("profiles", isDirectory: true)
    }

    private func reloadProfiles() {
        let files = (try? FileManager.default.contentsOfDirectory(atPath: profilesURL().path)) ?? []
        profileFiles = files.filter { $0.hasSuffix(".yaml") || $0.hasSuffix(".yml") }.sorted()
    }

    private func loadProfile(_ name: String) -> String? {
        let url = profilesURL().appendingPathComponent(name)
        return try? String(contentsOf: url, encoding: .utf8)
    }

    private func saveProfile(_ name: String, yaml: String) {
        let safe = name.isEmpty ? "未命名.yaml" : name
        let url = profilesURL().appendingPathComponent(safe)
        try? yaml.write(to: url, atomically: true, encoding: .utf8)
        reloadProfiles()
    }

    private func profileName(from url: String) -> String {
        let host = URL(string: url)?.host ?? "订阅"
        return "\(host).yaml"
    }
}

func formatBytes(_ value: UInt64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"]
    var amount = Double(value)
    var index = 0
    while amount >= 1024 && index < units.count - 1 {
        amount /= 1024
        index += 1
    }
    if index == 0 { return "\(value) \(units[index])" }
    return String(format: "%.1f %@", amount, units[index])
}

func formatRate(_ value: UInt64) -> String {
    formatBytes(value) + "/s"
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
    default: kind
    }
}

func modeTitle(_ mode: String) -> String {
    switch mode {
    case "rule": "规则"
    case "global": "全局"
    case "direct": "直连"
    default: mode
    }
}
