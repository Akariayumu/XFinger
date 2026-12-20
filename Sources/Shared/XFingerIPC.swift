// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import Foundation

public enum XFingerConstants {
    public static let socketPath = "/var/run/xfingerd.sock"
    public static let willUnlockNotification = "org.xstation.xfinger.willUnlock"
    public static let keychainService = "io.xstation.xfinger.unlock"
    public static let signingCertCommonName = "XFinger Dev Signing"
    public static let installedAppExecutable = "/Applications/XFinger.app/Contents/MacOS/XFinger"
    public static let firmwareDir = "/Library/Application Support/XFinger/firmware"
    public static let templateBaseDir = "/var/db/xfinger"
    public static let maxFingersPerUser = 5
    public static let maxMissesPerLock = 5
    public static let maxTypeAttemptsPerLock = 2
    public static let enrollStages = 12
}

public struct XFFingerRecord: Codable, Equatable {
    public var id: String
    public var label: String
    public var createdAt: TimeInterval

    public init(id: String, label: String, createdAt: TimeInterval = Date().timeIntervalSince1970) {
        self.id = id
        self.label = label
        self.createdAt = createdAt
    }
}

public struct XFRequest: Codable, CustomStringConvertible, CustomDebugStringConvertible {
    public var op: String
    public var fingerId: String?
    public var label: String?
    public var password: String?

    public init(op: String, fingerId: String? = nil, label: String? = nil, password: String? = nil) {
        self.op = op
        self.fingerId = fingerId
        self.label = label
        self.password = password
    }

    public var description: String {
        let pwDesc = (password == nil) ? "nil" : "<redacted>"
        return "XFRequest(op: \(op), fingerId: \(fingerId ?? "nil"), label: \(label ?? "nil"), password: \(pwDesc))"
    }

    public var debugDescription: String {
        return description
    }
}

public struct XFEvent: Codable, Equatable, Error, CustomStringConvertible, CustomDebugStringConvertible {
    public var kind: String
    public var stage: Int?
    public var totalStages: Int?
    public var fingerId: String?
    public var label: String?
    public var fingers: [XFFingerRecord]?
    public var sensorPresent: Bool?
    public var chipName: String?
    public var passwordConfigured: Bool?
    public var backedOff: Bool?
    public var password: String?
    public var code: String?
    public var message: String?

    public init(
        kind: String,
        stage: Int? = nil,
        totalStages: Int? = nil,
        fingerId: String? = nil,
        label: String? = nil,
        fingers: [XFFingerRecord]? = nil,
        sensorPresent: Bool? = nil,
        chipName: String? = nil,
        passwordConfigured: Bool? = nil,
        backedOff: Bool? = nil,
        password: String? = nil,
        code: String? = nil,
        message: String? = nil
    ) {
        self.kind = kind
        self.stage = stage
        self.totalStages = totalStages
        self.fingerId = fingerId
        self.label = label
        self.fingers = fingers
        self.sensorPresent = sensorPresent
        self.chipName = chipName
        self.passwordConfigured = passwordConfigured
        self.backedOff = backedOff
        self.password = password
        self.code = code
        self.message = message
    }

    public var description: String {
        let pwDesc = (password == nil) ? "nil" : "<redacted>"
        return "XFEvent(kind: \(kind), stage: \(stage.map(String.init) ?? "nil"), fingerId: \(fingerId ?? "nil"), code: \(code ?? "nil"), password: \(pwDesc))"
    }

    public var debugDescription: String {
        return description
    }
}
