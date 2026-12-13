import Foundation

/// The source stays beside the credentials in the private profile. Never use a
/// URL as a display name, preference key, error message or telemetry field.
struct ManagedProfile: Sendable, Equatable {
    let url: String
    let interval: Int
    let strict: Bool

    init?(_ text: String) {
        guard let first = text.split(maxSplits: 1, whereSeparator: { $0.isNewline }).first else { return nil }
        let parts = first.trimmingCharacters(in: .whitespaces.union(CharacterSet(charactersIn: "\u{FEFF}")))
            .split(whereSeparator: { $0.isWhitespace }).map(String.init)
        guard parts.count >= 2, parts[0] == "#!MANAGED-CONFIG", parts[1].utf8.count <= 4096,
              let parsed = URLComponents(string: parts[1]), parsed.scheme?.lowercased() == "https",
              let host = parsed.host, !host.isEmpty, parsed.user == nil,
              parsed.password == nil, parsed.fragment == nil else { return nil }
        var interval = 86400
        var strict = false
        var seen = Set<String>()
        for pair in parts.dropFirst(2) {
            let fields = pair.split(separator: "=", maxSplits: 1)
            guard fields.count == 2, seen.insert(String(fields[0])).inserted else { return nil }
            switch fields[0] {
            case "interval":
                guard let value = Int(fields[1]), (1...31_536_000).contains(value) else { return nil }
                interval = max(60, value)
            case "strict":
                guard let value = Bool(String(fields[1])) else { return nil }
                strict = value
            default: return nil
            }
        }
        self.url = parts[1]
        self.interval = interval
        self.strict = strict
    }

    func wrapping(_ yaml: String) -> String {
        "#!MANAGED-CONFIG \(url) interval=\(interval) strict=\(strict)\n" + yaml
    }
    var frequency: String {
        if interval % 3600 == 0 { return "每 \(interval / 3600) 小时" }
        if interval % 60 == 0 { return "每 \(interval / 60) 分钟" }
        return "每 \(interval) 秒"
    }
}

/// Captures the request at submit time. A delayed response cannot target a
/// different profile or an edited text field.
struct RefreshContext: Sendable, Equatable {
    var file: String
    var generation: UInt64
    var source: ManagedProfile
    var automatic: Bool
}

struct ProfileStore {
    let directory: URL
    private let fm = FileManager.default

    init(base: URL) {
        directory = base.appendingPathComponent("profiles", isDirectory: true)
    }

    func prepare() throws {
        let attributes: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        try fm.createDirectory(at: directory, withIntermediateDirectories: true, attributes: attributes)
        try fm.setAttributes(attributes, ofItemAtPath: directory.path)
    }

    func files() -> [String] {
        ((try? fm.contentsOfDirectory(atPath: directory.path)) ?? [])
            .filter { valid($0) }.sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    }

    private func valid(_ name: String) -> Bool {
        !name.hasPrefix(".") && !name.contains("/") && !name.contains("\0")
            && name.utf8.count <= 255 && ["yml", "yaml"].contains((name as NSString).pathExtension.lowercased())
    }

    private func location(_ name: String) throws -> URL {
        guard valid(name) else { throw CocoaError(.fileWriteInvalidFileName) }
        let file = directory.appendingPathComponent(name, isDirectory: false)
        if (try? file.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == true {
            throw CocoaError(.fileReadNoPermission)
        }
        return file
    }

    func load(_ name: String) throws -> String {
        let url = try location(name)
        let attrs = try fm.attributesOfItem(atPath: url.path)
        guard (attrs[.size] as? NSNumber)?.intValue ?? Int.max <= 8 * 1024 * 1024,
              attrs[.type] as? FileAttributeType == .typeRegular else { throw CocoaError(.fileReadTooLarge) }
        return try String(contentsOf: url, encoding: .utf8)
    }

    func save(_ text: String, as name: String) throws {
        try prepare()
        let file = try location(name)
        let data = Data(text.utf8)
        guard data.count <= 8 * 1024 * 1024 else { throw CocoaError(.fileReadTooLarge) }
        try data.write(to: file, options: .atomic)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }

    /// Only explicit opt-in creates this record. Pin the exact URL in the
    /// private directory, including its query, so changing tokens needs consent.
    private struct Schedule: Codable {
        let endpoint: String
        let success: Date
    }

    private func scheduleFile(_ name: String) throws -> URL {
        try location(name).deletingLastPathComponent().appendingPathComponent(".managed", isDirectory: true)
            .appendingPathComponent(name, isDirectory: false)
    }

    func lastUpdate(_ name: String, source: ManagedProfile) -> Date? {
        guard !source.strict, let url = try? scheduleFile(name),
              let bytes = try? Data(contentsOf: url),
              let settings = try? JSONDecoder().decode(Schedule.self, from: bytes),
              settings.endpoint == source.url else { return nil }
        return settings.success
    }

    func setSchedule(_ name: String, source: ManagedProfile?, date: Date = Date()) throws {
        let file = try scheduleFile(name)
        guard let source, !source.strict else {
            if fm.fileExists(atPath: file.path) { try fm.removeItem(at: file) }
            return
        }
        try prepare()
        try fm.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
        try JSONEncoder().encode(Schedule(endpoint: source.url, success: date)).write(to: file, options: .atomic)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }
}
