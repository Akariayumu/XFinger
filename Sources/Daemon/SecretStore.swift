// SPDX-License-Identifier: BSD-3-Clause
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

    public init(service: String = XFingerConstants.keychainService) {
        self.service = service
    }

    public func writeSecret(account: String, data: Data) -> OSStatus {
        _ = deleteSecret(account: account)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
        ]
        return SecItemAdd(query as CFDictionary, nil)
    }

    public func readSecret(account: String) -> Result<Data, KeychainStatusError> {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            return .failure(KeychainStatusError(status == errSecSuccess ? errSecDecode : status))
        }
        return .success(data)
    }

    public func deleteSecret(account: String) -> OSStatus {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        return (status == errSecItemNotFound) ? errSecSuccess : status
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
