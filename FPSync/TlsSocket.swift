import Darwin
import Foundation
import Security

/// Client TLS for classic services that announce `EnableServiceSSL`.
///
/// Why this exists: the vendored idevice FFI can *set up* a TLS session
/// (`idevice_start_session`) but cannot read one back. `idevice_to_stream`
/// returns a `ReadWriteOpaque` that only service constructors (`*_new`) accept;
/// handing it to `adapter_recv` reinterprets a foreign handle and crashes at the
/// first read (that is the `EXC_BAD_ACCESS` seen at the authorization step).
/// On iOS 16 `com.apple.atc` is exactly such a TLS service, so the handshake is
/// done here by the system TLS stack over our own socket, with the classic
/// pairing record's host certificate as the client identity.
final class TlsSocket {
    private let readStream: CFReadStream
    private let writeStream: CFWriteStream
    private let fd: CFSocketNativeHandle
    private let lock = NSLock()
    private var closed = false

    private init(readStream: CFReadStream, writeStream: CFWriteStream,
                 fd: CFSocketNativeHandle) {
        self.readStream = readStream
        self.writeStream = writeStream
        self.fd = fd
    }

    // MARK: - Opening

    static func connect(candidate: DirectLockdownTransport.Candidate,
                        port: UInt16,
                        pairingData: Data,
                        log: @escaping (String) -> Void) throws -> TlsSocket {
        let identity = try clientIdentity(pairingData: pairingData, log: log)

        guard let fd = DirectLockdownTransport.openSocket(from: candidate, port: port, log: log) else {
            throw LockdownFailure(message: String(format: L("免 VPN 直连：%@ 端口 %d 无法连接"),
                                                  candidate.name, Int(port)))
        }
        var receive = timeval(tv_sec: 30, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &receive,
                   socklen_t(MemoryLayout<timeval>.size))
        var sendTimeout = timeval(tv_sec: 30, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sendTimeout,
                   socklen_t(MemoryLayout<timeval>.size))

        var readStream: Unmanaged<CFReadStream>?
        var writeStream: Unmanaged<CFWriteStream>?
        CFStreamCreatePairWithSocket(kCFAllocatorDefault, fd, &readStream, &writeStream)
        guard let readRef = readStream, let writeRef = writeStream else {
            Darwin.close(fd)
            throw LockdownFailure(message: L("无法为服务端口创建 TLS 流"))
        }
        let read = readRef.takeRetainedValue()
        let write = writeRef.takeRetainedValue()

        guard let setReadProperty = readPropertySetter,
              let setWriteProperty = writePropertySetter else {
            CFReadStreamClose(read)
            CFWriteStreamClose(write)
            throw LockdownFailure(message: L("无法为服务端口创建 TLS 流"))
        }
        // The property keys are addressed by their CFString content so this file
        // does not depend on how the SDK imports the typed CFStream enums.
        let settings: NSDictionary = [
            "kCFStreamSSLIsServer": kCFBooleanFalse as AnyObject,
            "kCFStreamSSLValidatesCertificateChain": kCFBooleanFalse as AnyObject,
            "kCFStreamSSLCertificates": [identity] as NSArray,
        ]
        let propertyKey = "kCFStreamPropertySSLSettings" as CFString
        setReadProperty(read, propertyKey, settings)
        setWriteProperty(write, propertyKey, settings)

        guard CFWriteStreamOpen(write) else {
            let error = CFWriteStreamGetError(write)
            CFReadStreamClose(read)
            throw LockdownFailure(message: String(format: L("TLS 握手失败：%@"),
                                                  Self.describe(error)))
        }
        guard CFReadStreamOpen(read) else {
            let error = CFReadStreamGetError(read)
            CFWriteStreamClose(write)
            throw LockdownFailure(message: String(format: L("TLS 握手失败：%@"),
                                                  Self.describe(error)))
        }
        log(String(format: LD("直连配对：%@ 已建立系统 TLS 客户端通道"), candidate.name))
        return TlsSocket(readStream: read, writeStream: write, fd: fd)
    }

    // MARK: - I/O

    /// One blocking read. Returns nil on EOF, timeout or error.
    func read() -> Data? {
        lock.lock()
        let isClosed = closed
        lock.unlock()
        if isClosed { return nil }
        var buffer = [UInt8](repeating: 0, count: 8192)
        let count = CFReadStreamRead(readStream, &buffer, buffer.count)
        if count <= 0 { return nil }
        return Data(buffer[0..<count])
    }

    func write(_ data: Data) -> String? {
        lock.lock()
        let isClosed = closed
        lock.unlock()
        if isClosed { return L("连接已关闭") }
        let bytes = [UInt8](data)
        var sent = 0
        while sent < bytes.count {
            let count = bytes.withUnsafeBufferPointer { buffer -> Int in
                CFWriteStreamWrite(writeStream, buffer.baseAddress! + sent,
                                   bytes.count - sent)
            }
            if count <= 0 {
                let error = CFWriteStreamGetError(writeStream)
                return String(format: L("TLS 发送失败：%@"), Self.describe(error))
            }
            sent += count
        }
        return nil
    }

    func close() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        lock.unlock()
        // Unblock a read that is parked in CFReadStreamRead before tearing the
        // streams down, otherwise the watchdog cannot interrupt the handshake.
        shutdown(fd, SHUT_RDWR)
        CFReadStreamClose(readStream)
        CFWriteStreamClose(writeStream)
    }

    private static func describe(_ error: CFStreamError) -> String {
        if error.domain == 0 && error.error == 0 { return "流状态未知" }
        return "domain=\(error.domain) code=\(error.error)"
    }

    // MARK: - Client identity from the pairing record

    private typealias ReadSetProperty = @convention(c) (CFReadStream, CFString,
                                                        CFTypeRef) -> Bool
    private typealias WriteSetProperty = @convention(c) (CFWriteStream, CFString,
                                                        CFTypeRef) -> Bool

    /// `CFReadStreamSetProperty` / `CFWriteStreamSetProperty` are taken through
    /// `dlsym` for the same reason as `SecIdentityCreate`: it keeps the CFStream
    /// property-key type out of the compile-time picture.
    private static let readPropertySetter: ReadSetProperty? =
        symbol("CFReadStreamSetProperty", in: coreFoundationPath)
    private static let writePropertySetter: WriteSetProperty? =
        symbol("CFWriteStreamSetProperty", in: coreFoundationPath)

    private static let coreFoundationPath =
        "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
    private static let securityPath =
        "/System/Library/Frameworks/Security.framework/Security"

    private static func symbol<T>(_ name: String, in path: String, as type: T.Type = T.self) -> T? {
        guard let handle = dlopen(path, RTLD_LAZY),
              let symbol = dlsym(handle, name) else { return nil }
        return unsafeBitCast(symbol, to: T.self)
    }

    private typealias IdentityCreate = @convention(c) (CFAllocator?, SecCertificate,
                                                       SecKey) -> Unmanaged<SecIdentity>?

    /// `SecIdentityCreate` is not in the public SDK but is exported by Security
    /// on every iOS this app targets; resolve it lazily so a missing symbol only
    /// fails this one code path instead of the whole app.
    private static let identityCreate: IdentityCreate? =
        symbol("SecIdentityCreate", in: securityPath)

    private static func clientIdentity(pairingData: Data,
                                       log: @escaping (String) -> Void) throws -> SecIdentity {
        guard let plist = try? PropertyListSerialization.propertyList(from: pairingData,
                                                                     format: nil),
              let record = plist as? [String: Any] else {
            throw LockdownFailure(message: L("配对记录不是有效的 plist"))
        }
        guard let certificatePEM = record["HostCertificate"] as? Data,
              let keyPEM = record["HostPrivateKey"] as? Data,
              let certificateDER = der(fromPEM: certificatePEM),
              let keyDER = der(fromPEM: keyPEM) else {
            throw LockdownFailure(message: L("配对记录里没有主机证书或私钥"))
        }
        guard let certificate = SecCertificateCreateWithData(nil, certificateDER as CFData) else {
            throw LockdownFailure(message: L("配对记录里的主机证书无法解析"))
        }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        ]
        var key = SecKeyCreateWithData(keyDER as CFData, attributes as CFDictionary, nil)
        if key == nil, let unwrapped = pkcs1(fromPKCS8: keyDER) {
            key = SecKeyCreateWithData(unwrapped as CFData, attributes as CFDictionary, nil)
        }
        guard let privateKey = key else {
            throw LockdownFailure(message: L("无法从配对记录还原主机私钥（仅支持 RSA）"))
        }
        guard let create = identityCreate else {
            throw LockdownFailure(message: L("系统没有导出 SecIdentityCreate，无法建立客户端 TLS"))
        }
        guard let identity = create(nil, certificate, privateKey)?.takeRetainedValue() else {
            throw LockdownFailure(message: L("无法组合主机证书与私钥"))
        }
        log(LD("直连配对：已从配对记录取出主机证书，作为 TLS 客户端身份"))
        return identity
    }

    private static func der(fromPEM data: Data) -> Data? {
        guard let text = String(data: data, encoding: .utf8) else { return nil }
        let base64 = text.split(separator: "\n")
            .filter { !$0.hasPrefix("-----") }
            .joined()
        guard !base64.isEmpty else { return nil }
        return Data(base64Encoded: base64, options: .ignoreUnknownCharacters)
    }

    // MARK: - Minimal DER helpers (PKCS#8 → PKCS#1)

    private struct Element {
        let tag: UInt8
        let start: Int
        let end: Int
    }

    private static func readElement(_ bytes: [UInt8], _ index: inout Int) -> Element? {
        guard index + 1 < bytes.count else { return nil }
        let tag = bytes[index]
        index += 1
        var length = Int(bytes[index])
        index += 1
        if length & 0x80 != 0 {
            let count = length & 0x7F
            guard count > 0, count <= 4, index + count <= bytes.count else { return nil }
            length = 0
            for _ in 0..<count {
                length = (length << 8) | Int(bytes[index])
                index += 1
            }
        }
        guard length >= 0, index + length <= bytes.count else { return nil }
        let start = index
        let end = index + length
        index = end
        return Element(tag: tag, start: start, end: end)
    }

    private static func pkcs1(fromPKCS8 der: Data) -> Data? {
        let bytes = [UInt8](der)
        var outerIndex = 0
        guard let outer = readElement(bytes, &outerIndex), outer.tag == 0x30 else { return nil }
        var index = outer.start
        guard let version = readElement(bytes, &index), version.tag == 0x02 else { return nil }
        guard let algorithm = readElement(bytes, &index), algorithm.tag == 0x30 else { return nil }
        guard let key = readElement(bytes, &index), key.tag == 0x04 else { return nil }
        guard key.end <= outer.end else { return nil }
        return Data(bytes[key.start..<key.end])
    }
}
