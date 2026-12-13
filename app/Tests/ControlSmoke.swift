import Foundation

#if !canImport(SwiftUI)
// Observation and view binding are supplied by SwiftUI on macOS. On Linux these
// inert definitions let the same control model talk to the real C ABI.
protocol ObservableObject {}
@propertyWrapper struct Published<Value> { var wrappedValue: Value }
struct Binding<Value> {
    init(get: @escaping () -> Value, set: @escaping (Value) -> Void) {}
}
#endif

@main
@MainActor
enum Smoke {
    static func expect(_ title: String, _ ready: () -> Bool) async throws {
        for _ in 0..<500 {
            if ready() { print("PASS  \(title)"); return }
            try await Task.sleep(for: .milliseconds(10))
        }
        throw NSError(domain: "ControlSmoke", code: 1, userInfo: [NSLocalizedDescriptionKey: title])
    }

    static func main() async throws {
        let key = "MalachiTest." + UUID().uuidString
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(key, isDirectory: true)
        let defaults = UserDefaults(suiteName: key)!
        defer {
            try? FileManager.default.removeItem(at: root)
            defaults.removePersistentDomain(forName: key)
        }
        let store = ProfileStore(base: root)
        let profile = """
        #!MANAGED-CONFIG https://example.invalid/profile?key=fixture interval=43200
        [Proxy]
        A = anytls, one.example.invalid, 443, password=demo
        B = anytls, two.example.invalid, 443, password=demo
        [Proxy Group]
        Exit = select, A, B
        Media = select, Exit, DIRECT
        [Rule]
        FINAL,Media
        """
        let parsed = ManagedProfile(profile)!
        precondition(parsed.interval == 43200 && !parsed.strict)
        precondition(ManagedProfile("#!MANAGED-CONFIG http://a.example/") == nil)
        precondition(ManagedProfile("#!MANAGED-CONFIG https://a.example/ interval=0") == nil)
        precondition(ManagedProfile("#!MANAGED-CONFIG https://a.example/ interval=1 interval=2") == nil)
        precondition(ManagedProfile("#!MANAGED-CONFIG https://a.example/ strict=true")?.strict == true)
        let model = AppModel(directory: root, defaults: defaults)
        try await expect("C ABI hello") { !model.coreVersion.isEmpty }
        model.importFile(profile, name: "Fixture.conf")
        try await expect("inspect before apply") { model.inspection?.applicable == true && !model.hasConfig }
        model.applyInspection()
        try await expect("managed profile, catalog and nested path") {
            !model.busy && model.managed == parsed && model.members.count == 3
                && model.policyPath("Media") == ["Media", "Exit", "A"]
        }
        precondition(model.lastUpdate == nil)
        model.setAutomaticRefresh(true)
        precondition(model.lastUpdate != nil)
        let saved = try store.load("Fixture.yaml")
        precondition(ManagedProfile(saved) == parsed)
        precondition((try? store.load("../Fixture.yaml")) == nil)
        let other = ManagedProfile("#!MANAGED-CONFIG https://example.invalid/profile?key=changed")!
        precondition(store.lastUpdate("Fixture.yaml", source: other) == nil)
        let perms = try FileManager.default.attributesOfItem(atPath: store.directory.appendingPathComponent("Fixture.yaml").path)
        precondition((perms[.posixPermissions] as? NSNumber)?.intValue == 0o600)
        let originalMembers = model.members
        model.select(group: "Exit", proxy: "B")
        try await expect("selection keeps membership") {
            model.members == originalMembers && model.policyPath("Media").last == "B"
        }
        model.setMode(.global)
        try await expect("global mode") { model.mode == .global }
        try store.save("proxies: [bad\n", as: "bad.yaml")
        model.activateProfile("bad.yaml")
        try await expect("invalid Apply keeps the old profile") { !model.busy && !model.banner.isEmpty && model.profileName == "Fixture.yaml" }
        model.mixedDraft = "0"
        model.applyListen()
        try await expect("listener uses last successful YAML") {
            !model.busy && model.configured.mixed == 0 && model.mode == .global && model.policyPath("Media").last == "B"
        }
        model.shutdown()
        let reopened = AppModel(directory: root, defaults: defaults)
        defer { reopened.shutdown() }
        try await expect("restart restores profile, schedule and policy") {
            !reopened.busy && reopened.lastUpdate != nil && reopened.policyPath("Media").last == "B"
        }
        reopened.setAutomaticRefresh(false)
        precondition(store.lastUpdate("Fixture.yaml", source: parsed) == nil)
        print("PASS  schedule disabled")

        // Cross the 64-entry page boundary for nodes, groups and members at once.
        // This forces a partial final page, and exercises nested group navigation.
        let nodes = (0..<129).map { "Edge\($0)" }
        let exits = nodes.joined(separator: ", ")
        let groups = (0..<70).map { "Apps\($0)" }
        let large = (["[Proxy]"]
            + nodes.map { "\($0) = anytls, node.example.invalid, 443, password=demo" }
            + ["[Proxy Group]", "Exit = select, " + exits]
            + groups.map { "\($0) = select, Exit, " + exits + ", DIRECT" }
            + ["[Rule]", "FINAL,Apps69"]).joined(separator: "\n")
        reopened.importFile(large, name: "Large.conf")
        try await expect("large import preview") { reopened.inspection?.applicable == true }
        reopened.applyInspection()
        try await expect("complete paged catalog across three sections") {
            reopened.profileName == "Large.yaml" && reopened.proxies.map(\.name) == nodes
                && reopened.groups.count == 72 && reopened.members.count == 72
                && reopened.members["GLOBAL"] == nodes + ["DIRECT"]
                && reopened.members["Exit"] == nodes
                && groups.allSatisfy { reopened.members[$0] == ["Exit"] + nodes + ["DIRECT"] }
        }
        let complete = reopened.members
        for i in 112...128 { reopened.select(group: "Exit", proxy: nodes[i]) }
        try await expect("rapid selection preserves members and final path") {
            reopened.policyPath("Apps69") == ["Apps69", "Exit", "Edge128"] && reopened.members == complete
        }
        reopened.activateProfile("Fixture.yaml")
        try await expect("switch profile clears the paged catalog") {
            !reopened.busy && reopened.profileName == "Fixture.yaml" && reopened.members == originalMembers
                && reopened.proxy(named: "Edge128") == nil && reopened.group(named: "Apps69") == nil
                && reopened.policyPath("Media") == ["Media", "Exit", "B"]
        }
    }
}
