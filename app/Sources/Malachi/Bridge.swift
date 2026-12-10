import Darwin
import Foundation

@_silgen_name("malachi_init")
func malachi_init(_ path: UnsafePointer<CChar>?) -> Int32

@_silgen_name("malachi_poll_fd")
func malachi_poll_fd() -> Int32

@_silgen_name("malachi_submit")
func malachi_submit(_ ptr: UnsafePointer<UInt8>?, _ len: UInt) -> Int32

@_silgen_name("malachi_poll")
func malachi_poll(
    _ outPtr: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
    _ outLen: UnsafeMutablePointer<UInt>?
) -> Int32

@_silgen_name("malachi_free")
func malachi_free(_ ptr: UnsafeMutablePointer<UInt8>?, _ len: UInt)

final class MalachiBridge {
    private let queue = DispatchQueue(label: "app.malachi.bridge")
    private var source: DispatchSourceRead?
    private var nextID: UInt64 = 1
    var onEvent: ((ServerEvent) -> Void)?

    func start(dataDirectory: String) {
        dataDirectory.withCString { pointer in
            _ = malachi_init(pointer)
        }
        let fd = malachi_poll_fd()
        guard fd >= 0 else { return }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in
            var junk = [UInt8](repeating: 0, count: 256)
            while Darwin.read(fd, &junk, junk.count) > 0 {}
            var batch: [ServerEvent] = []
            while let event = self?.pollOne() {
                batch.append(event)
            }
            guard !batch.isEmpty else { return }
            DispatchQueue.main.async {
                batch.forEach { self?.onEvent?($0) }
            }
        }
        source.setCancelHandler { _ = fd }
        source.resume()
        self.source = source
        submit(.snapshot)
    }

    func submit(_ body: ClientCommand.Body) {
        let id = queue.sync { () -> UInt64 in
            nextID += 1
            return nextID
        }
        let command = ClientCommand(requestID: id, body: body)
        let data = command.encode()
        data.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
            _ = malachi_submit(base, UInt(raw.count))
        }
    }

    private func pollOne() -> ServerEvent? {
        var pointer: UnsafeMutablePointer<UInt8>?
        var length: UInt = 0
        let code = malachi_poll(&pointer, &length)
        guard code == 1, let pointer else { return nil }
        let data = Data(bytes: pointer, count: Int(length))
        malachi_free(pointer, length)
        return ServerMessage.decode(data)
    }
}
