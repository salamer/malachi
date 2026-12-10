import Foundation

struct ProtoWriter {
    var data = Data()

    mutating func varint(_ field: Int, _ value: UInt64) {
        guard value != 0 else { return }
        key(field, 0)
        uvarint(value)
    }

    mutating func bool(_ field: Int, _ value: Bool) {
        guard value else { return }
        key(field, 0)
        uvarint(1)
    }

    mutating func string(_ field: Int, _ value: String) {
        guard !value.isEmpty else { return }
        bytes(field, Data(value.utf8))
    }

    mutating func bytes(_ field: Int, _ value: Data) {
        key(field, 2)
        uvarint(UInt64(value.count))
        data.append(value)
    }

    mutating func message(_ field: Int, _ body: Data) {
        key(field, 2)
        uvarint(UInt64(body.count))
        data.append(body)
    }

    mutating func empty(_ field: Int) {
        key(field, 2)
        uvarint(0)
    }

    private mutating func key(_ field: Int, _ wire: Int) {
        uvarint(UInt64(field << 3 | wire))
    }

    private mutating func uvarint(_ value: UInt64) {
        var value = value
        repeat {
            var byte = UInt8(value & 0x7F)
            value >>= 7
            if value != 0 { byte |= 0x80 }
            data.append(byte)
        } while value != 0
    }
}

enum ProtoValue {
    case varint(UInt64)
    case bytes(Data)
}

struct ProtoReader {
    let data: Data
    var index = 0

    mutating func next() -> (Int, ProtoValue)? {
        guard index < data.count else { return nil }
        guard let key = readVarint() else { return nil }
        let field = Int(key >> 3)
        switch key & 7 {
        case 0:
            guard let value = readVarint() else { return nil }
            return (field, .varint(value))
        case 2:
            guard let length = readVarint(), index + Int(length) <= data.count else { return nil }
            let start = index
            index += Int(length)
            return (field, .bytes(data.subdata(in: start..<index)))
        case 1:
            guard index + 8 <= data.count else { return nil }
            index += 8
            return (field, .varint(0))
        case 5:
            guard index + 4 <= data.count else { return nil }
            index += 4
            return (field, .varint(0))
        default:
            return nil
        }
    }

    private mutating func readVarint() -> UInt64? {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        while index < data.count && shift < 64 {
            let byte = data[data.index(data.startIndex, offsetBy: index)]
            index += 1
            result |= UInt64(byte & 0x7F) << shift
            if byte & 0x80 == 0 { return result }
            shift += 7
        }
        return nil
    }
}

struct ClientCommand {
    var requestID: UInt64
    var body: Body

    enum Body {
        case validate(String)
        case apply(yaml: String, profile: String, listen: ListenPatch?)
        case start
        case stop
        case setMode(String)
        case select(group: String, proxy: String)
        case testDelay(name: String, url: String, timeoutMs: UInt32)
        case close(UInt64)
        case systemProxy(Bool)
        case snapshot
        case fetch(url: String, userAgent: String)
        case logLevel(String)
    }

    struct ListenPatch {
        var http: UInt32?
        var socks: UInt32?
        var mixed: UInt32?
        var allowLan: Bool?
    }

    func encode() -> Data {
        var writer = ProtoWriter()
        writer.varint(1, requestID)
        switch body {
        case .validate(let yaml):
            var inner = ProtoWriter()
            inner.string(1, yaml)
            writer.message(10, inner.data)
        case .apply(let yaml, let profile, let listen):
            var inner = ProtoWriter()
            inner.string(1, yaml)
            inner.string(2, profile)
            if let listen {
                inner.bool(3, true)
                var patch = ProtoWriter()
                if let http = listen.http {
                    patch.bool(1, true)
                    patch.varint(2, UInt64(http))
                }
                if let socks = listen.socks {
                    patch.bool(3, true)
                    patch.varint(4, UInt64(socks))
                }
                if let mixed = listen.mixed {
                    patch.bool(5, true)
                    patch.varint(6, UInt64(mixed))
                }
                if let allow = listen.allowLan {
                    patch.bool(7, true)
                    patch.bool(8, allow)
                }
                inner.message(4, patch.data)
            }
            writer.message(11, inner.data)
        case .start:
            writer.empty(12)
        case .stop:
            writer.empty(13)
        case .setMode(let mode):
            var inner = ProtoWriter()
            inner.string(1, mode)
            writer.message(14, inner.data)
        case .select(let group, let proxy):
            var inner = ProtoWriter()
            inner.string(1, group)
            inner.string(2, proxy)
            writer.message(15, inner.data)
        case .testDelay(let name, let url, let timeoutMs):
            var inner = ProtoWriter()
            inner.string(1, name)
            inner.string(2, url)
            inner.varint(3, UInt64(timeoutMs))
            writer.message(16, inner.data)
        case .close(let id):
            var inner = ProtoWriter()
            inner.varint(1, id)
            writer.message(17, inner.data)
        case .systemProxy(let enabled):
            writer.message(18, encodeSystem(enabled))
        case .snapshot:
            writer.empty(19)
        case .fetch(let url, let userAgent):
            var inner = ProtoWriter()
            inner.string(1, url)
            inner.string(2, userAgent)
            writer.message(20, inner.data)
        case .logLevel(let level):
            var inner = ProtoWriter()
            inner.string(1, level)
            writer.message(21, inner.data)
        }
        return writer.data
    }

    private func encodeSystem(_ enabled: Bool) -> Data {
        var inner = ProtoWriter()
        inner.keyPublic(1, 0)
        inner.uvarintPublic(enabled ? 1 : 0)
        return inner.data
    }
}

extension ProtoWriter {
    mutating func keyPublic(_ field: Int, _ wire: Int) { uvarintPublic(UInt64(field << 3 | wire)) }
    mutating func uvarintPublic(_ value: UInt64) {
        var value = value
        repeat {
            var byte = UInt8(value & 0x7F)
            value >>= 7
            if value != 0 { byte |= 0x80 }
            data.append(byte)
        } while value != 0
    }
}

struct TrafficState: Equatable {
    var uploadTotal: UInt64 = 0
    var downloadTotal: UInt64 = 0
    var uploadSpeed: UInt64 = 0
    var downloadSpeed: UInt64 = 0
}

struct ProxyState: Identifiable, Equatable {
    var id: String { name }
    var name: String
    var kind: String
    var server: String
    var port: UInt32
    var delayMs: UInt32
    var hasDelay: Bool
    var error: String
    var udp: Bool
}

struct GroupState: Identifiable, Equatable {
    var id: String { name }
    var name: String
    var kind: String
    var now: String
    var proxies: [String]
}

struct RuleState: Identifiable, Equatable {
    var id: String { text + target }
    var type: String
    var payload: String
    var target: String
    var text: String
}

struct ConnectionState: Identifiable, Equatable {
    var id: UInt64
    var network: String
    var source: String
    var destination: String
    var host: String
    var rule: String
    var proxy: String
    var chain: String
    var upload: UInt64
    var download: UInt64
    var startMs: Int64
    var endMs: Int64
    var active: Bool
}

struct LogState: Identifiable, Equatable {
    var id: UInt64
    var unixMs: Int64
    var level: String
    var message: String
}

struct ListenState: Equatable {
    var httpPort: UInt32 = 0
    var socksPort: UInt32 = 0
    var mixedPort: UInt32 = 0
    var allowLan = false
    var bind = "127.0.0.1"
    var dnsEnabled = false
    var dnsListen = ""
}

struct DelayState: Equatable {
    var name: String
    var delayMs: UInt32
    var ok: Bool
    var error: String
}

struct AppSnapshot: Equatable {
    var running = false
    var mode = "rule"
    var profileName = ""
    var systemProxy = false
    var traffic = TrafficState()
    var proxies: [ProxyState] = []
    var groups: [GroupState] = []
    var rules: [RuleState] = []
    var connections: [ConnectionState] = []
    var logs: [LogState] = []
    var listen = ListenState()
    var hasConfig = false
    var warnings: [String] = []
    var version = ""
}

enum ServerEvent {
    case result(requestID: UInt64, ok: Bool, message: String, snapshot: AppSnapshot?, delays: [DelayState])
    case snapshot(AppSnapshot)
    case eventTraffic(TrafficState)
    case eventConnection(ConnectionState)
    case eventLog(LogState)
    case eventDelay(DelayState)
    case eventSnapshot(AppSnapshot)
    case subscription(requestID: UInt64, ok: Bool, message: String, yaml: String)
}

enum ServerMessage {
    static func decode(_ data: Data) -> ServerEvent? {
        var reader = ProtoReader(data: data)
        var requestID: UInt64 = 0
        var event: ServerEvent?
        while let (field, value) = reader.next() {
            switch (field, value) {
            case (1, .varint(let id)):
                requestID = id
            case (2, .bytes(let body)):
                event = decodeResult(requestID, body)
            case (3, .bytes(let body)):
                event = .snapshot(decodeSnapshot(body))
            case (4, .bytes(let body)):
                event = decodeEvent(body)
            case (5, .bytes(let body)):
                event = decodeSubscription(requestID, body)
            default:
                break
            }
        }
        return event
    }
}

private func decodeResult(_ requestID: UInt64, _ data: Data) -> ServerEvent {
    var reader = ProtoReader(data: data)
    var ok = false
    var message = ""
    var snapshot: AppSnapshot?
    var delays: [DelayState] = []
    while let (field, value) = reader.next() {
        switch (field, value) {
        case (1, .varint(let flag)): ok = flag != 0
        case (2, .bytes(let text)): message = string(text)
        case (3, .bytes(let body)): snapshot = decodeSnapshot(body)
        case (4, .bytes(let body)): delays.append(decodeDelay(body))
        default: break
        }
    }
    return .result(requestID: requestID, ok: ok, message: message, snapshot: snapshot, delays: delays)
}

private func decodeSubscription(_ requestID: UInt64, _ data: Data) -> ServerEvent {
    var reader = ProtoReader(data: data)
    var ok = false
    var message = ""
    var yaml = ""
    while let (field, value) = reader.next() {
        switch (field, value) {
        case (1, .varint(let flag)): ok = flag != 0
        case (2, .bytes(let text)): message = string(text)
        case (3, .bytes(let text)): yaml = string(text)
        default: break
        }
    }
    return .subscription(requestID: requestID, ok: ok, message: message, yaml: yaml)
}

private func decodeEvent(_ data: Data) -> ServerEvent? {
    var reader = ProtoReader(data: data)
    while let (field, value) = reader.next() {
        guard case .bytes(let body) = value else { continue }
        switch field {
        case 1: return .eventTraffic(decodeTraffic(body))
        case 2: return .eventConnection(decodeConnection(body))
        case 3: return .eventLog(decodeLog(body))
        case 4: return .eventDelay(decodeDelay(body))
        case 5: return .eventSnapshot(decodeSnapshot(body))
        default: break
        }
    }
    return nil
}

private func decodeSnapshot(_ data: Data) -> AppSnapshot {
    var reader = ProtoReader(data: data)
    var snap = AppSnapshot()
    while let (field, value) = reader.next() {
        switch (field, value) {
        case (1, .varint(let flag)): snap.running = flag != 0
        case (2, .bytes(let text)): snap.mode = string(text)
        case (3, .bytes(let text)): snap.profileName = string(text)
        case (4, .varint(let flag)): snap.systemProxy = flag != 0
        case (5, .bytes(let body)): snap.traffic = decodeTraffic(body)
        case (6, .bytes(let body)): snap.proxies.append(decodeProxy(body))
        case (7, .bytes(let body)): snap.groups.append(decodeGroup(body))
        case (8, .bytes(let body)): snap.rules.append(decodeRule(body))
        case (9, .bytes(let body)): snap.connections.append(decodeConnection(body))
        case (10, .bytes(let body)): snap.logs.append(decodeLog(body))
        case (11, .bytes(let body)): snap.listen = decodeListen(body)
        case (12, .varint(let flag)): snap.hasConfig = flag != 0
        case (13, .bytes(let text)): snap.warnings.append(string(text))
        case (14, .bytes(let text)): snap.version = string(text)
        default: break
        }
    }
    return snap
}

private func decodeTraffic(_ data: Data) -> TrafficState {
    var reader = ProtoReader(data: data)
    var traffic = TrafficState()
    while let (field, value) = reader.next() {
        guard case .varint(let number) = value else { continue }
        switch field {
        case 1: traffic.uploadTotal = number
        case 2: traffic.downloadTotal = number
        case 3: traffic.uploadSpeed = number
        case 4: traffic.downloadSpeed = number
        default: break
        }
    }
    return traffic
}

private func decodeProxy(_ data: Data) -> ProxyState {
    var reader = ProtoReader(data: data)
    var item = ProxyState(name: "", kind: "", server: "", port: 0, delayMs: 0, hasDelay: false, error: "", udp: false)
    while let (field, value) = reader.next() {
        switch (field, value) {
        case (1, .bytes(let text)): item.name = string(text)
        case (2, .bytes(let text)): item.kind = string(text)
        case (3, .bytes(let text)): item.server = string(text)
        case (4, .varint(let number)): item.port = UInt32(number)
        case (5, .varint(let number)): item.delayMs = UInt32(number)
        case (6, .varint(let flag)): item.hasDelay = flag != 0
        case (7, .bytes(let text)): item.error = string(text)
        case (8, .varint(let flag)): item.udp = flag != 0
        default: break
        }
    }
    return item
}

private func decodeGroup(_ data: Data) -> GroupState {
    var reader = ProtoReader(data: data)
    var item = GroupState(name: "", kind: "", now: "", proxies: [])
    while let (field, value) = reader.next() {
        switch (field, value) {
        case (1, .bytes(let text)): item.name = string(text)
        case (2, .bytes(let text)): item.kind = string(text)
        case (3, .bytes(let text)): item.now = string(text)
        case (4, .bytes(let text)): item.proxies.append(string(text))
        default: break
        }
    }
    return item
}

private func decodeRule(_ data: Data) -> RuleState {
    var reader = ProtoReader(data: data)
    var item = RuleState(type: "", payload: "", target: "", text: "")
    while let (field, value) = reader.next() {
        guard case .bytes(let text) = value else { continue }
        switch field {
        case 1: item.type = string(text)
        case 2: item.payload = string(text)
        case 3: item.target = string(text)
        case 4: item.text = string(text)
        default: break
        }
    }
    return item
}

private func decodeConnection(_ data: Data) -> ConnectionState {
    var reader = ProtoReader(data: data)
    var item = ConnectionState(id: 0, network: "", source: "", destination: "", host: "", rule: "", proxy: "", chain: "", upload: 0, download: 0, startMs: 0, endMs: 0, active: false)
    while let (field, value) = reader.next() {
        switch (field, value) {
        case (1, .varint(let number)): item.id = number
        case (2, .bytes(let text)): item.network = string(text)
        case (3, .bytes(let text)): item.source = string(text)
        case (4, .bytes(let text)): item.destination = string(text)
        case (5, .bytes(let text)): item.host = string(text)
        case (6, .bytes(let text)): item.rule = string(text)
        case (7, .bytes(let text)): item.proxy = string(text)
        case (8, .bytes(let text)): item.chain = string(text)
        case (9, .varint(let number)): item.upload = number
        case (10, .varint(let number)): item.download = number
        case (11, .varint(let number)): item.startMs = Int64(bitPattern: number)
        case (12, .varint(let number)): item.endMs = Int64(bitPattern: number)
        case (13, .varint(let flag)): item.active = flag != 0
        default: break
        }
    }
    return item
}

private func decodeLog(_ data: Data) -> LogState {
    var reader = ProtoReader(data: data)
    var item = LogState(id: 0, unixMs: 0, level: "", message: "")
    while let (field, value) = reader.next() {
        switch (field, value) {
        case (1, .varint(let number)): item.id = number
        case (2, .varint(let number)): item.unixMs = Int64(bitPattern: number)
        case (3, .bytes(let text)): item.level = string(text)
        case (4, .bytes(let text)): item.message = string(text)
        default: break
        }
    }
    return item
}

private func decodeListen(_ data: Data) -> ListenState {
    var reader = ProtoReader(data: data)
    var item = ListenState()
    while let (field, value) = reader.next() {
        switch (field, value) {
        case (1, .varint(let number)): item.httpPort = UInt32(number)
        case (2, .varint(let number)): item.socksPort = UInt32(number)
        case (3, .varint(let number)): item.mixedPort = UInt32(number)
        case (4, .varint(let flag)): item.allowLan = flag != 0
        case (5, .bytes(let text)): item.bind = string(text)
        case (6, .varint(let flag)): item.dnsEnabled = flag != 0
        case (7, .bytes(let text)): item.dnsListen = string(text)
        default: break
        }
    }
    return item
}

private func decodeDelay(_ data: Data) -> DelayState {
    var reader = ProtoReader(data: data)
    var item = DelayState(name: "", delayMs: 0, ok: false, error: "")
    while let (field, value) = reader.next() {
        switch (field, value) {
        case (1, .bytes(let text)): item.name = string(text)
        case (2, .varint(let number)): item.delayMs = UInt32(number)
        case (3, .varint(let flag)): item.ok = flag != 0
        case (4, .bytes(let text)): item.error = string(text)
        default: break
        }
    }
    return item
}

private func string(_ data: Data) -> String {
    String(data: data, encoding: .utf8) ?? ""
}
