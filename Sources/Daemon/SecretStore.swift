// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import Foundation
import OpenDirectory
import Security

public enum SecretStoreError: Error, Equatable {
    case invalidCredentials
    case notConfigured
    case passwordOutdated
    case keychainFailure(OSStatus)
}

public protocol PasswordVerifying {
    func verifyPassword(username: String, password: String) -> Bool
}

public struct KeychainStatusError: Error, Equatable {
    public let status: OSStatus
    public init(_ status: OSStatus) { self.status = status }
}

public protocol KeychainStoring {
    func writeSecret(account: String, data: Data) -> OSStatus
    func readSecret(account: String) -> Result<Data, KeychainStatusError>
    func deleteSecret(account: String) -> OSStatus
}

public final class OpenDirectoryPasswordVerifier: PasswordVerifying {
    public init() {}

    public func verifyPassword(username: String, password: String) -> Bool {
        guard !username.isEmpty, !password.isEmpty else { return false }
        do {
            let session = ODSession.default()
            let node = try ODNode(session: session, type: ODNodeType(kODNodeTypeLocalNodes))
            let record = try node.record(withRecordType: kODRecordTypeUsers, name: username, attributes: nil)
            try record.verifyPassword(password)
            return true
        } catch {
            return false
        }
    }
}

public final class SystemKeychainBackend: KeychainStoring {
    private let service: String
    private let keychainPath: String
    private let lock = NSLock()
    private var cachedKeychain: SecKeychain?

    public init(
        service: String = XFingerConstants.keychainService,
        keychainPath: String = "/Library/Keychains/System.keychain"
    ) {
        self.service = service
        self.keychainPath = keychainPath
    }

    private init(service: String, keychainPath: String, openedKeychain: SecKeychain) {
        self.service = service
        self.keychainPath = keychainPath
        self.cachedKeychain = openedKeychain
    }

    public static func createTemporaryForTesting(
        at path: String,
        password: String,
        service: String = XFingerConstants.keychainService
    ) throws -> SystemKeychainBackend {
        var unmanagedKc: Unmanaged<SecKeychain>?
        let st = path.withCString { cPath in
            password.withCString { cPw in
                xf_syskc_create_temp(cPath, cPw, &unmanagedKc)
            }
        }
        guard st == errSecSuccess, let valid = unmanagedKc?.takeRetainedValue() else {
            throw KeychainStatusError(st == errSecSuccess ? errSecInternalError : st)
        }
        return SystemKeychainBackend(service: service, keychainPath: path, openedKeychain: valid)
    }

    private func resolveKeychain() -> Result<SecKeychain, KeychainStatusError> {
        lock.lock()
        defer { lock.unlock() }
        if let existing = cachedKeychain {
            return .success(existing)
        }
        var unmanagedKc: Unmanaged<SecKeychain>?
        let st = keychainPath.withCString { cPath in
            xf_syskc_open(cPath, &unmanagedKc)
        }
        guard st == errSecSuccess, let valid = unmanagedKc?.takeRetainedValue() else {
            return .failure(KeychainStatusError(st == errSecSuccess ? errSecNoSuchKeychain : st))
        }
        cachedKeychain = valid
        return .success(valid)
    }

    public func writeSecret(account: String, data: Data) -> OSStatus {
        guard case .success(let kc) = resolveKeychain() else {
            if case .failure(let err) = resolveKeychain() { return err.status }
            return errSecNoSuchKeychain
        }
        return service.withCString { cSvc in
            account.withCString { cAcc in
                data.withUnsafeBytes { rawBuf in
                    guard let base = rawBuf.baseAddress else { return errSecParam }
                    return xf_syskc_write_generic(kc, cSvc, cAcc, base, rawBuf.count)
                }
            }
        }
    }

    public func readSecret(account: String) -> Result<Data, KeychainStatusError> {
        switch resolveKeychain() {
        case .failure(let err):
            return .failure(err)
        case .success(let kc):
            var unmanagedData: Unmanaged<CFData>?
            let st = service.withCString { cSvc in
                account.withCString { cAcc in
                    xf_syskc_read_generic(kc, cSvc, cAcc, &unmanagedData)
                }
            }
            guard st == errSecSuccess, let out = unmanagedData?.takeRetainedValue() as Data? else {
                return .failure(KeychainStatusError(st == errSecSuccess ? errSecDecode : st))
            }
            return .success(out)
        }
    }

    public func deleteSecret(account: String) -> OSStatus {
        switch resolveKeychain() {
        case .failure(let err):
            return err.status
        case .success(let kc):
            return service.withCString { cSvc in
                account.withCString { cAcc in
                    xf_syskc_delete_generic(kc, cSvc, cAcc)
                }
            }
        }
    }
}

public final class SecretStore {
    private let verifier: PasswordVerifying
    private let keychain: KeychainStoring

    public init(
        verifier: PasswordVerifying = OpenDirectoryPasswordVerifier(),
        keychain: KeychainStoring = SystemKeychainBackend()
    ) {
        self.verifier = verifier
        self.keychain = keychain
    }

    public func verifySystemPassword(username: String, password: String) -> Bool {
        return verifier.verifyPassword(username: username, password: password)
    }

    public func saveUnlockPassword(username: String, password: String) throws {
        guard verifier.verifyPassword(username: username, password: password) else {
            throw SecretStoreError.invalidCredentials
        }
        var data = Data(password.utf8)
        defer {
            data.resetBytes(in: 0..<data.count)
        }
        let st = keychain.writeSecret(account: username, data: data)
        guard st == errSecSuccess else {
            throw SecretStoreError.keychainFailure(st)
        }
    }

    public func hasStoredPassword(username: String) -> Bool {
        switch keychain.readSecret(account: username) {
        case .success(var data):
            data.resetBytes(in: 0..<data.count)
            return true
        case .failure:
            return false
        }
    }

    public func loadValidatedUnlockPassword(username: String) -> Result<String, SecretStoreError> {
        switch keychain.readSecret(account: username) {
        case .failure(let err):
            if err.status == errSecItemNotFound {
                return .failure(.notConfigured)
            }
            return .failure(.keychainFailure(err.status))
        case .success(var data):
            defer {
                data.resetBytes(in: 0..<data.count)
            }
            guard let pw = String(data: data, encoding: .utf8), !pw.isEmpty else {
                return .failure(.notConfigured)
            }
            guard verifier.verifyPassword(username: username, password: pw) else {
                return .failure(.passwordOutdated)
            }
            return .success(pw)
        }
    }

    public func clearUnlockPassword(username: String) throws {
        let st = keychain.deleteSecret(account: username)
        guard st == errSecSuccess else {
            throw SecretStoreError.keychainFailure(st)
        }
    }
}
