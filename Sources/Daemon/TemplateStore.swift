// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import Darwin
import Foundation

public enum TemplateStoreError: Error, Equatable {
    case invalidIdentifier
    case maxFingersReached
    case notFound
    case ioFailure(String)
}

public final class TemplateStore {
    private let baseDirectory: URL
    private let lock = NSLock()

    public init(baseDirectory: URL = URL(fileURLWithPath: XFingerConstants.templateBaseDir, isDirectory: true)) {
        self.baseDirectory = baseDirectory
    }

    private func isSafeId(_ id: String) -> Bool {
        guard !id.isEmpty && id.count <= 64 else { return false }
        for scalar in id.unicodeScalars {
            let v = scalar.value
            let ok = (v >= 0x30 && v <= 0x39) || (v >= 0x41 && v <= 0x5A) ||
                     (v >= 0x61 && v <= 0x7A) || v == 0x2D || v == 0x5F
            if !ok { return false }
        }
        return true
    }

    private func ensureUserDirectory(uid: uid_t) throws -> URL {
        let fm = FileManager.default
        if !fm.fileExists(atPath: baseDirectory.path) {
            try fm.createDirectory(at: baseDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        _ = chmod(baseDirectory.path, 0o700)

        let userDir = baseDirectory.appendingPathComponent(String(uid), isDirectory: true)
        var isDir: ObjCBool = false
        if fm.fileExists(atPath: userDir.path, isDirectory: &isDir) {
            let vals = try userDir.resourceValues(forKeys: [.isSymbolicLinkKey])
            if vals.isSymbolicLink == true || !isDir.boolValue {
                throw TemplateStoreError.ioFailure("Refusing symlink or non-directory user store")
            }
        } else {
            try fm.createDirectory(at: userDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        if chmod(userDir.path, 0o700) != 0 {
            throw TemplateStoreError.ioFailure("chmod 0700 failed on \(userDir.path)")
        }
        return userDir
    }

    private func manifestURL(in userDir: URL) -> URL {
        return userDir.appendingPathComponent("manifest.json", isDirectory: false)
    }

    private func templateURL(in userDir: URL, fingerId: String) -> URL {
        return userDir.appendingPathComponent("\(fingerId).ftauth", isDirectory: false)
    }

    private func readManifestUnlocked(userDir: URL) throws -> [XFFingerRecord] {
        let url = manifestURL(in: userDir)
        guard FileManager.default.fileExists(atPath: url.path) else {
            return []
        }
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode([XFFingerRecord].self, from: data)
    }

    private func writeAtomic0600(data: Data, to targetURL: URL) throws {
        let tmpURL = targetURL.deletingLastPathComponent()
            .appendingPathComponent(".tmp-\(UUID().uuidString)", isDirectory: false)
        let fd = open(tmpURL.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw TemplateStoreError.ioFailure("open temporary file failed")
        }
        var writeErr: Error?
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var offset = 0
            while offset < rawBuf.count {
                let n = write(fd, base.advanced(by: offset), rawBuf.count - offset)
                if n < 0 {
                    if errno == EINTR { continue }
                    writeErr = TemplateStoreError.ioFailure("write failed")
                    break
                }
                offset += n
            }
        }
        _ = fchmod(fd, 0o600)
        _ = fsync(fd)
        close(fd)

        if let err = writeErr {
            try? FileManager.default.removeItem(at: tmpURL)
            throw err
        }
        if rename(tmpURL.path, targetURL.path) != 0 {
            try? FileManager.default.removeItem(at: tmpURL)
            throw TemplateStoreError.ioFailure("atomic rename failed")
        }
    }

    public func listFingers(uid: uid_t) throws -> [XFFingerRecord] {
        lock.lock()
        defer { lock.unlock() }
        let userDir = try ensureUserDirectory(uid: uid)
        return try readManifestUnlocked(userDir: userDir)
    }

    public func loadTemplates(uid: uid_t) throws -> [(record: XFFingerRecord, data: Data)] {
        lock.lock()
        defer { lock.unlock() }
        let userDir = try ensureUserDirectory(uid: uid)
        let records = try readManifestUnlocked(userDir: userDir)
        var out: [(XFFingerRecord, Data)] = []
        for rec in records {
            guard isSafeId(rec.id) else { continue }
            let tURL = templateURL(in: userDir, fingerId: rec.id)
            if let data = try? Data(contentsOf: tURL), !data.isEmpty {
                out.append((rec, data))
            }
        }
        return out
    }

    @discardableResult
    public func saveFinger(uid: uid_t, fingerId: String, label: String, templateData: Data) throws -> XFFingerRecord {
        guard isSafeId(fingerId), !templateData.isEmpty else {
            throw TemplateStoreError.invalidIdentifier
        }
        let cleanLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        let finalLabel = cleanLabel.isEmpty ? fingerId : String(cleanLabel.prefix(48))

        lock.lock()
        defer { lock.unlock() }
        let userDir = try ensureUserDirectory(uid: uid)
        var records = try readManifestUnlocked(userDir: userDir)

        if let idx = records.firstIndex(where: { $0.id == fingerId }) {
            records[idx].label = finalLabel
        } else {
            if records.count >= XFingerConstants.maxFingersPerUser {
                throw TemplateStoreError.maxFingersReached
            }
            records.append(XFFingerRecord(id: fingerId, label: finalLabel))
        }

        let tURL = templateURL(in: userDir, fingerId: fingerId)
        try writeAtomic0600(data: templateData, to: tURL)
        let manifestData = try JSONEncoder().encode(records)
        try writeAtomic0600(data: manifestData, to: manifestURL(in: userDir))
        return records.first(where: { $0.id == fingerId })!
    }

    public func renameFinger(uid: uid_t, fingerId: String, newLabel: String) throws {
        guard isSafeId(fingerId) else { throw TemplateStoreError.invalidIdentifier }
        let cleanLabel = String(newLabel.trimmingCharacters(in: .whitespacesAndNewlines).prefix(48))
        guard !cleanLabel.isEmpty else { throw TemplateStoreError.invalidIdentifier }

        lock.lock()
        defer { lock.unlock() }
        let userDir = try ensureUserDirectory(uid: uid)
        var records = try readManifestUnlocked(userDir: userDir)
        guard let idx = records.firstIndex(where: { $0.id == fingerId }) else {
            throw TemplateStoreError.notFound
        }
        records[idx].label = cleanLabel
        let manifestData = try JSONEncoder().encode(records)
        try writeAtomic0600(data: manifestData, to: manifestURL(in: userDir))
    }

    public func deleteFinger(uid: uid_t, fingerId: String) throws {
        guard isSafeId(fingerId) else { throw TemplateStoreError.invalidIdentifier }
        lock.lock()
        defer { lock.unlock() }
        let userDir = try ensureUserDirectory(uid: uid)
        var records = try readManifestUnlocked(userDir: userDir)
        let prevCount = records.count
        records.removeAll { $0.id == fingerId }
        guard records.count != prevCount else {
            throw TemplateStoreError.notFound
        }
        let tURL = templateURL(in: userDir, fingerId: fingerId)
        try? FileManager.default.removeItem(at: tURL)
        let manifestData = try JSONEncoder().encode(records)
        try writeAtomic0600(data: manifestData, to: manifestURL(in: userDir))
    }
}
