// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import CoreGraphics
import Darwin
import Foundation
import IOKit
import Security
import SystemConfiguration

@_silgen_name("proc_pidpath")
private func c_proc_pidpath(_ pid: Int32, _ buffer: UnsafeMutableRawPointer, _ buffersize: UInt32) -> Int32

public struct PeerInfo: Equatable {
    public let uid: uid_t
    public let pid: pid_t
    public let executablePath: String
    public let isAuthorizedClient: Bool

    public init(uid: uid_t, pid: pid_t, executablePath: String, isAuthorizedClient: Bool) {
        self.uid = uid
        self.pid = pid
        self.executablePath = executablePath
        self.isAuthorizedClient = isAuthorizedClient
    }
}

public struct ConsoleSessionState: Equatable {
    public let consoleUid: uid_t?
    public let username: String?
    public let isScreenLocked: Bool

    public init(consoleUid: uid_t?, username: String?, isScreenLocked: Bool) {
        self.consoleUid = consoleUid
        self.username = username
        self.isScreenLocked = isScreenLocked
    }
}

public protocol PeerValidating {
    func validatePeer(fd: Int32) -> PeerInfo?
    func currentConsoleState() -> ConsoleSessionState
}

public final class SystemPeerValidator: PeerValidating {
    private let expectedAppPath: String
    private let certCN: String

    public init(
        expectedAppPath: String = XFingerConstants.installedAppExecutable,
        certCN: String = XFingerConstants.signingCertCommonName
    ) {
        self.expectedAppPath = expectedAppPath
        self.certCN = certCN
    }

    public func validatePeer(fd: Int32) -> PeerInfo? {
        var cred = xucred()
        var credLen = socklen_t(MemoryLayout<xucred>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &cred, &credLen) == 0 else {
            return nil
        }

        var peerPid: pid_t = 0
        var pidLen = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEEREPID, &peerPid, &pidLen) == 0, peerPid > 0 else {
            return nil
        }

        var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let n = c_proc_pidpath(peerPid, &pathBuf, UInt32(pathBuf.count))
        guard n > 0 else {
            return nil
        }
        let execPath = String(cString: pathBuf)
        let authorized = verifyAuthorizedBinary(uid: cred.cr_uid, pid: peerPid, execPath: execPath)
        return PeerInfo(uid: cred.cr_uid, pid: peerPid, executablePath: execPath, isAuthorizedClient: authorized)
    }

    public static func codeSigningRequirementString(certCN: String) -> String {
        let escaped = certCN
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "certificate leaf[subject.CN] = \"\(escaped)\""
    }

    private func verifyAuthorizedBinary(uid: uid_t, pid: pid_t, execPath: String) -> Bool {
        if execPath == expectedAppPath {
            return verifyLiveProcessSignature(pid: pid)
        }
        if uid == 0 && (execPath == "/usr/local/libexec/xfinger/xfingerctl" ||
                        execPath == "/Library/Application Support/XFinger/xfingerd") {
            return true
        }
        return false
    }

    private func verifyLiveProcessSignature(pid: pid_t) -> Bool {
        let attrs: [CFString: Any] = [kSecGuestAttributePid: NSNumber(value: pid)]
        var guestCode: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &guestCode) == errSecSuccess,
              let liveCode = guestCode else {
            return false
        }
        let reqString = Self.codeSigningRequirementString(certCN: certCN)
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(reqString as CFString, [], &requirement) == errSecSuccess,
              let req = requirement else {
            return false
        }
        return SecCodeCheckValidity(liveCode, [], req) == errSecSuccess
    }

    public func currentConsoleState() -> ConsoleSessionState {
        var uid: uid_t = 0
        guard let cfName = SCDynamicStoreCopyConsoleUser(nil, &uid, nil) else {
            return ConsoleSessionState(consoleUid: nil, username: nil, isScreenLocked: false)
        }
        let name = cfName as String
        if name.isEmpty || name == "loginwindow" {
            return ConsoleSessionState(consoleUid: nil, username: nil, isScreenLocked: true)
        }
        let locked = queryConsoleScreenLocked(targetUid: uid)
        return ConsoleSessionState(consoleUid: uid, username: name, isScreenLocked: locked)
    }

    private func queryConsoleScreenLocked(targetUid: uid_t) -> Bool {
        let root = IORegistryGetRootEntry(kIOMainPortDefault)
        if root != IO_OBJECT_NULL {
            defer { IOObjectRelease(root) }
            if let prop = IORegistryEntryCreateCFProperty(root, "IOConsoleUsers" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? [[String: Any]] {
                for entry in prop {
                    let entryUid = (entry["kCGSSessionUserIDKey"] as? NSNumber)?.uint32Value
                    let onConsole = (entry["kCGSSessionOnConsoleKey"] as? NSNumber)?.boolValue ?? false
                    if entryUid == targetUid && onConsole {
                        if let locked = entry["CGSSessionScreenIsLocked"] as? Bool {
                            return locked
                        }
                        if let lockedNum = entry["CGSSessionScreenIsLocked"] as? NSNumber {
                            return lockedNum.boolValue
                        }
                        return false
                    }
                }
            }
        }
        if let dict = CGSessionCopyCurrentDictionary() as? [String: Any] {
            if let locked = dict["CGSSessionScreenIsLocked"] as? Bool { return locked }
            if let lockedNum = dict["CGSSessionScreenIsLocked"] as? NSNumber { return lockedNum.boolValue }
        }
        return false
    }
}
