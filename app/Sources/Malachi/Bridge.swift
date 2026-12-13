import CMalachi
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif
import Foundation

struct ListenPatch: Sendable {
    var http: UInt32?
    var socks: UInt32?
    var mixed: UInt32?
    var allowLan: Bool?
}

enum Command: Sendable {
    case hello
    case inspect(text: String, format: Malachi_V2_ProfileFormat, nodesOnly: Bool)
    case apply(yaml: String, name: String, listen: ListenPatch?)
    case start
    case stop
    case setMode(Malachi_V2_Mode)
    case select(group: String, proxy: String)
    case probe(target: String, url: String, timeoutMs: UInt32, offset: UInt32, limit: UInt32)
    case close(UInt64)
    case systemProxy(Bool)
    case getState
    case fetch(url: String, userAgent: String)
    case logLevel(Malachi_V2_LogLevel)
    case page(Malachi_V2_PageRequest)
    case events(Malachi_V2_EventFilter)
}

enum RequestKind: Sendable {
    case hello
    case inspect(name: String, source: String, nodesOnly: Bool, refresh: RefreshContext?)
    case apply(name: String, text: String, startAfter: Bool, listen: ListenPatch?, save: Bool)
    case start
    case stop
    case mode
    case select
    case probe(target: String, url: String, timeoutMs: UInt32)
    case close
    case systemProxy
    case state(resync: Bool)
    case fetch(file: String, refresh: RefreshContext?)
    case live
    case logLevel
    case page(section: Malachi_V2_Section, replace: Bool, group: String)
    case events
}

struct Inbound: Sendable {
    var batch: Malachi_V2_PollBatch
    var kinds: [UInt64: RequestKind]
}

final class MalachiBridge: @unchecked Sendable {
    private let queue = DispatchQueue(label: "app.malachi.bridge")
    private var handle: UInt64 = 0
    private var fd: Int32 = -1
    private var source: DispatchSourceRead?
    private var nextID: UInt64 = 0
    private var kinds: [UInt64: RequestKind] = [:]
    var onInbound: (@MainActor @Sendable (Inbound) -> Void)?
    var onReady: (@MainActor @Sendable () -> Void)?
    var onFault: (@MainActor @Sendable (String) -> Void)?

    func open(dataDirectory: String) {
        queue.async { [self] in
            if malachi_abi_version() != 2 {
                self.fault("原生库 ABI 不是 2")
                return
            }
            let bytes = Array(dataDirectory.utf8)
            var handle: UInt64 = 0
            var fd: Int32 = -1
            let code = bytes.withUnsafeBufferPointer { buffer in
                malachi_open(buffer.baseAddress, buffer.count, &handle, &fd)
            }
            guard code == 0, handle != 0, fd >= 0 else {
                self.fault(statusText(code))
                return
            }
            self.handle = handle
            self.fd = fd
            let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: self.queue)
            source.setEventHandler { [self] in
                self.deliverReadyBatches()
            }
            source.resume()
            self.source = source
            DispatchQueue.main.async {
                self.onReady?()
            }
        }
    }

    func submit(_ command: Command, ifGeneration: UInt64?, kind: RequestKind) {
        queue.async {
            self.enqueue(command, ifGeneration: ifGeneration, kind: kind, attempts: 0)
        }
    }

    func shutdownBlocking() {
        let sem = DispatchSemaphore(value: 0)
        queue.async {
            guard self.handle != 0 else {
                sem.signal()
                return
            }
            self.waitForStop()
            if let source = self.source {
                let fd = self.fd
                source.setCancelHandler {
                    if fd >= 0 { _ = close(fd) }
                    withExtendedLifetime(source) {}
                    sem.signal()
                }
                source.cancel()
                self.source = nil
                self.fd = -1
            } else {
                sem.signal()
            }
        }
        _ = sem.wait(timeout: .now() + 3)
        queue.sync {
            guard handle != 0 else { return }
            _ = malachi_close(handle)
            handle = 0
            kinds.removeAll()
        }
    }

    private func enqueue(_ command: Command, ifGeneration: UInt64?, kind: RequestKind, attempts: Int) {
        guard handle != 0 else {
            fault("内核未打开")
            return
        }
        nextID += 1
        let id = nextID
        let message = clientMessage(command, id: id, ifGeneration: ifGeneration)
        guard let data = try? message.serializedData() else {
            fault("无法编码命令")
            return
        }
        let code = data.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return -2 }
            return malachi_submit(handle, base, raw.count)
        }
        if code == 0 {
            kinds[id] = kind
            return
        }
        if code == -3, attempts < 5 {
            deliver(drain())
            // Keep FIFO order. The separate Rust runtime can make progress while
            // this serial bridge backs off for at most 31 ms in total.
            usleep(UInt32(1 << attempts) * 1000)
            enqueue(command, ifGeneration: ifGeneration, kind: kind, attempts: attempts + 1)
            return
        }
        fault(statusText(code))
    }

    private func waitForStop() {
        nextID += 1
        let id = nextID
        var message = Malachi_V2_ClientMessage()
        message.requestID = id
        message.protocolMajor = 2
        message.stop = Malachi_V2_Empty()
        guard let data = try? message.serializedData() else { return }
        _ = data.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return -2 }
            return malachi_submit(handle, base, raw.count)
        }
        let deadline = Date().addingTimeInterval(2)
        while Date() < deadline {
            let batches = drain()
            if batches.isEmpty {
                usleep(20_000)
                continue
            }
            for batch in batches {
                if let decoded = try? Malachi_V2_PollBatch(serializedBytes: batch),
                   decoded.replies.contains(where: { $0.requestID == id }) {
                    return
                }
            }
        }
    }

    private let batchLimit = 16

    private func deliverReadyBatches() {
        guard source != nil, handle != 0 else { return }
        let batches = drain()
        deliver(batches)
        // Yield to pending commands, then finish polling even if the FD stays
        // readable and the dispatch source coalesces additional wakeups.
        if batches.count == batchLimit {
            queue.async { [weak self] in self?.deliverReadyBatches() }
        }
    }

    private func drain() -> [Data] {
        var batches: [Data] = []
        while batches.count < batchLimit {
            var pointer: UnsafePointer<UInt8>?
            var length = 0
            let code = malachi_poll(handle, &pointer, &length)
            if code == 0 { break }
            guard code == 1, let pointer, length > 0 else {
                fault(statusText(code))
                break
            }
            let data = Data(bytes: pointer, count: length)
            malachi_free(pointer, length)
            batches.append(data)
        }
        return batches
    }

    private func deliver(_ batches: [Data]) {
        for batch in batches {
            guard let decoded = try? Malachi_V2_PollBatch(serializedBytes: batch) else {
                fault("无法解码内核消息")
                continue
            }
            var matched: [UInt64: RequestKind] = [:]
            for reply in decoded.replies {
                if let kind = kinds.removeValue(forKey: reply.requestID) {
                    matched[reply.requestID] = kind
                }
            }
            let inbound = Inbound(batch: decoded, kinds: matched)
            DispatchQueue.main.async {
                self.onInbound?(inbound)
            }
        }
    }

    private func fault(_ message: String) {
        DispatchQueue.main.async {
            self.onFault?(message)
        }
    }
}

private func clientMessage(_ command: Command, id: UInt64, ifGeneration: UInt64?) -> Malachi_V2_ClientMessage {
    var message = Malachi_V2_ClientMessage()
    message.requestID = id
    message.protocolMajor = 2
    if let ifGeneration {
        message.ifGeneration = ifGeneration
    }
    switch command {
    case .hello:
        message.hello = Malachi_V2_Empty()
    case .inspect(let text, let format, let nodesOnly):
        var request = Malachi_V2_InspectRequest()
        request.text = text
        request.format = format
        request.surgeNodesOnly = nodesOnly
        message.inspect = request
    case .apply(let yaml, let name, let listen):
        var request = Malachi_V2_ApplyRequest()
        request.yaml = yaml
        request.profileName = name
        if let listen {
            var override = Malachi_V2_ListenOverride()
            if let http = listen.http { override.httpPort = http }
            if let socks = listen.socks { override.socksPort = socks }
            if let mixed = listen.mixed { override.mixedPort = mixed }
            if let allowLan = listen.allowLan { override.allowLan = allowLan }
            request.listen = override
        }
        message.apply = request
    case .start:
        message.start = Malachi_V2_Empty()
    case .stop:
        message.stop = Malachi_V2_Empty()
    case .setMode(let mode):
        var request = Malachi_V2_ModeRequest()
        request.mode = mode
        message.setMode = request
    case .select(let group, let proxy):
        var request = Malachi_V2_SelectRequest()
        request.group = group
        request.proxy = proxy
        message.select = request
    case .probe(let target, let url, let timeoutMs, let offset, let limit):
        var request = Malachi_V2_ProbeRequest()
        request.target = target
        request.url = url
        request.timeoutMs = timeoutMs
        request.offset = offset
        request.limit = limit
        message.testDelay = request
    case .close(let id):
        var request = Malachi_V2_CloseConnectionRequest()
        request.id = id
        message.closeConnection = request
    case .systemProxy(let enabled):
        var request = Malachi_V2_SystemProxyRequest()
        request.enabled = enabled
        message.setSystemProxy = request
    case .getState:
        message.getState = Malachi_V2_Empty()
    case .fetch(let url, let userAgent):
        var request = Malachi_V2_FetchRequest()
        request.url = url
        request.userAgent = userAgent
        message.fetchSubscription = request
    case .logLevel(let level):
        var request = Malachi_V2_LogLevelRequest()
        request.level = level
        message.setLogLevel = request
    case .page(let request):
        message.getPage = request
    case .events(let filter):
        message.setEvents = filter
    }
    return message
}

private func statusText(_ code: Int32) -> String {
    switch code {
    case -1: "内核句柄无效"
    case -2: "命令格式无效"
    case -3: "内核忙，命令没有入队"
    case -4: "Swift 消息与原生库版本不一致"
    case -5: "原生桥读写失败"
    case -6: "原生桥内部错误"
    case -7: "系统代理仍待恢复"
    case -8: "请求编号无效"
    case -9: "请求超过大小上限"
    default: "原生桥返回 \(code)"
    }
}
