// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import Darwin
import Foundation

public final class DaemonStreamToken {
    private let lock = NSLock()
    private var fd: Int32
    private var cancelled = false
    private var readerActive = false
    public let hasNoSigPipeEnabled: Bool

    init(fd: Int32, readerWillOwnClose: Bool) {
        self.fd = fd
        self.readerActive = readerWillOwnClose
        if fd >= 0 {
            var val: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            if getsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &val, &len) == 0 {
                self.hasNoSigPipeEnabled = (val != 0)
            } else {
                self.hasNoSigPipeEnabled = false
            }
        } else {
            self.hasNoSigPipeEnabled = false
        }
    }

    deinit {
        lock.lock()
        let shouldClose = (!readerActive && fd >= 0)
        let targetFd = fd
        if shouldClose {
            fd = -1
        }
        lock.unlock()
        if shouldClose {
            Darwin.close(targetFd)
        }
    }

    public func cancel() {
        lock.lock()
        guard !cancelled else {
            lock.unlock()
            return
        }
        cancelled = true
        let currentFd = fd
        let closeImmediately = !readerActive
        if closeImmediately {
            fd = -1
        }
        lock.unlock()

        if currentFd >= 0 {
            let msg = "{\"op\":\"cancel\"}\n"
            _ = msg.withCString { ptr in
                Darwin.send(currentFd, ptr, strlen(ptr), MSG_DONTWAIT)
            }
            Darwin.shutdown(currentFd, SHUT_RDWR)
            if closeImmediately {
                Darwin.close(currentFd)
            }
        }
    }

    fileprivate func finishReader() {
        lock.lock()
        readerActive = false
        let currentFd = fd
        fd = -1
        lock.unlock()
        if currentFd >= 0 {
            Darwin.close(currentFd)
        }
    }
}

public final class DaemonClient {
    private let socketPath: String
    private let ioQueue = DispatchQueue(label: "io.xstation.xfinger.client", attributes: .concurrent)

    public init(socketPath: String = XFingerConstants.socketPath) {
        self.socketPath = socketPath
    }

    private func connectSocket() -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return -1 }

        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(socketPath.utf8CString)
        guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            close(fd)
            return -1
        }
        withUnsafeMutablePointer(to: &addr.sun_path) { sunPtr in
            let raw = UnsafeMutableRawPointer(sunPtr).assumingMemoryBound(to: CChar.self)
            for (i, b) in bytes.enumerated() {
                raw[i] = b
            }
        }
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.connect(fd, saPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else {
            close(fd)
            return -1
        }
        return fd
    }

    private func writeRequest(_ req: XFRequest, to fd: Int32) -> Bool {
        guard var data = try? JSONEncoder().encode(req) else { return false }
        data.append(0x0A)
        defer {
            if req.password != nil {
                data.resetBytes(in: 0..<data.count)
            }
        }
        return data.withUnsafeBytes { rawBuf -> Bool in
            guard let base = rawBuf.baseAddress else { return false }
            var offset = 0
            while offset < rawBuf.count {
                let n = Darwin.send(fd, base.advanced(by: offset), rawBuf.count - offset, 0)
                if n <= 0 {
                    if n < 0 && errno == EINTR { continue }
                    return false
                }
                offset += n
            }
            return true
        }
    }

    private func readEventLine(from fd: Int32) -> XFEvent? {
        var line = Data()
        defer {
            line.resetBytes(in: 0..<line.count)
        }
        var byte: UInt8 = 0
        while line.count < 65536 {
            let n = Darwin.recv(fd, &byte, 1, 0)
            if n == 0 {
                if line.isEmpty { return nil }
                break
            }
            if n < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if byte == 0x0A {
                break
            }
            line.append(byte)
        }
        guard !line.isEmpty else { return nil }
        return try? JSONDecoder().decode(XFEvent.self, from: line)
    }

    public func send(_ request: XFRequest, completion: @escaping (XFEvent) -> Void) {
        ioQueue.async { [weak self] in
            guard let self = self else { return }
            let fd = self.connectSocket()
            guard fd >= 0 else {
                DispatchQueue.main.async {
                    completion(XFEvent(kind: "error", code: "daemon_unreachable", message: "无法连接 xfingerd 守护进程"))
                }
                return
            }
            defer { close(fd) }
            guard self.writeRequest(request, to: fd),
                  let evt = self.readEventLine(from: fd) else {
                DispatchQueue.main.async {
                    completion(XFEvent(kind: "error", code: "ipc_error", message: "与守护进程通信中断"))
                }
                return
            }
            DispatchQueue.main.async {
                completion(evt)
            }
        }
    }

    @discardableResult
    public func startStream(_ request: XFRequest, onEvent: @escaping (XFEvent) -> Void) -> DaemonStreamToken {
        let fd = connectSocket()
        guard fd >= 0 else {
            let token = DaemonStreamToken(fd: -1, readerWillOwnClose: false)
            DispatchQueue.main.async {
                onEvent(XFEvent(kind: "error", code: "daemon_unreachable", message: "无法连接 xfingerd 守护进程"))
            }
            return token
        }

        let token = DaemonStreamToken(fd: fd, readerWillOwnClose: true)
        ioQueue.async { [weak self] in
            defer {
                token.finishReader()
            }
            guard let self = self else {
                token.cancel()
                return
            }
            guard self.writeRequest(request, to: fd) else {
                token.cancel()
                return
            }
            while let evt = self.readEventLine(from: fd) {
                DispatchQueue.main.async {
                    onEvent(evt)
                }
            }
            token.cancel()
        }
        return token
    }
}
