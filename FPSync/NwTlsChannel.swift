import Foundation
import Network
import Security

/// TLS client channel on top of Network.framework.
///
/// ATC only accepts a TLS client that presents the host certificate from the
/// pairing record, and the device certificate cannot be verified against the
/// system root store, so the trust block accepts everything and the pairing
/// identity is installed as the local identity. Network.framework drives the
/// handshake through its own state machine, which avoids the `CFStream` problem
/// where the stream never leaves `opening`.
final class NwTlsChannel {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "com.voring.fpsync.nwtls.connection")
    private let logger: (String) -> Void

    static func connect(host: String, port: UInt16, pairingData: Data,
                        log: @escaping (String) -> Void) throws -> NwTlsChannel {
        let identity = try TlsSocket.clientIdentity(pairingData: pairingData, log: log)
        guard let secIdentity = sec_identity_create(identity) else {
            throw LockdownFailure(message: LD("无法组合主机证书与私钥"))
        }
        let tlsOptions = NWProtocolTLS.Options()
        let security = tlsOptions.securityProtocolOptions
        sec_protocol_options_set_local_identity(security, secIdentity)
        sec_protocol_options_set_min_tls_protocol_version(security, .TLSv12)
        sec_protocol_options_set_verify_block(
            security,
            { _, _, complete in complete(true) },
            DispatchQueue(label: "com.voring.fpsync.nwtls.verify"))
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw LockdownFailure(message: LD("服务端口无效：\(port)"))
        }
        let parameters = NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())
        let connection = NWConnection(host: NWEndpoint.Host(host),
                                      port: nwPort,
                                      using: parameters)
        let channel = NwTlsChannel(connection: connection, log: log)
        try channel.waitUntilReady(host: host, port: port)
        return channel
    }

    private init(connection: NWConnection, log: @escaping (String) -> Void) {
        self.connection = connection
        self.logger = log
    }

    private func waitUntilReady(host: String, port: UInt16) throws {
        logger(String(format: LD("Network TLS：连接 %@:%d"), host, Int(port)))
        let semaphore = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var failure: String?
        var settled = false
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                lock.lock()
                let alreadySettled = settled
                settled = true
                lock.unlock()
                if !alreadySettled { semaphore.signal() }
            case .failed(let error):
                lock.lock()
                if !settled {
                    settled = true
                    failure = "\(error)"
                    semaphore.signal()
                }
                lock.unlock()
            case .cancelled:
                lock.lock()
                if !settled {
                    settled = true
                    failure = failure ?? LD("已取消")
                    semaphore.signal()
                }
                lock.unlock()
            default:
                break
            }
        }
        connection.start(queue: queue)
        if semaphore.wait(timeout: .now() + 15) == .timedOut {
            connection.cancel()
            throw LockdownFailure(message: String(format: L("TLS 握手失败：%@"), LD("超时")))
        }
        lock.lock()
        let detail = failure
        lock.unlock()
        if let detail {
            connection.cancel()
            throw LockdownFailure(message: String(format: L("TLS 握手失败：%@"), detail))
        }
        logger(LD("Network TLS：握手完成"))
    }

    /// Blocking read used by the ATC frame parser. Returns nil on EOF or error.
    func read() -> Data? {
        let semaphore = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var payload: Data?
        var failure: String?
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, isComplete, error in
            lock.lock()
            if let data, !data.isEmpty {
                payload = data
            } else if let error {
                failure = "\(error)"
            } else if isComplete {
                failure = LD("对端关闭连接")
            }
            lock.unlock()
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 30) == .timedOut {
            logger(LD("Network TLS：读超时"))
            return nil
        }
        lock.lock()
        defer { lock.unlock() }
        if let failure {
            logger(String(format: LD("Network TLS：读结束 %@"), failure))
            return nil
        }
        if payload == nil { logger(LD("Network TLS：没有更多数据")) }
        return payload
    }

    /// Blocking write. Returns an error description on failure.
    func write(_ data: Data) -> String? {
        let semaphore = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var failure: String?
        connection.send(content: data, completion: .contentProcessed { error in
            if let error {
                lock.lock()
                failure = "\(error)"
                lock.unlock()
            }
            semaphore.signal()
        })
        if semaphore.wait(timeout: .now() + 30) == .timedOut {
            return LD("TLS 发送超时")
        }
        lock.lock()
        defer { lock.unlock() }
        if let failure {
            logger(String(format: LD("Network TLS：写失败 %@"), failure))
        }
        return failure
    }

    func close() {
        connection.cancel()
    }
}
