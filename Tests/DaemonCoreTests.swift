// SPDX-License-Identifier: BSD-3-Clause
import Darwin
import Foundation

// Mock implementations injected into DaemonEngine & SecretStore for deterministic testing.
final class MockPeerValidator: PeerValidating {
    var consoleState: ConsoleSessionState
    var stubPeer: PeerInfo?

    init(consoleState: ConsoleSessionState, stubPeer: PeerInfo? = nil) {
        self.consoleState = consoleState
        self.stubPeer = stubPeer
    }

    func validatePeer(fd: Int32) -> PeerInfo? {
        return stubPeer
    }

    func currentConsoleState() -> ConsoleSessionState {
        return consoleState
    }
}

final class MockPasswordVerifier: PasswordVerifying {
    var validPasswords: [String: String] = [:]

    func verifyPassword(username: String, password: String) -> Bool {
        return validPasswords[username] == password
    }
}

final class InMemoryKeychainBackend: KeychainStoring {
    var storage: [String: Data] = [:]

    func writeSecret(account: String, data: Data) -> OSStatus {
        storage[account] = data
        return errSecSuccess
    }

    func readSecret(account: String) -> Result<Data, KeychainStatusError> {
        guard let d = storage[account] else {
            return .failure(KeychainStatusError(errSecItemNotFound))
        }
        return .success(d)
    }

    func deleteSecret(account: String) -> OSStatus {
        storage.removeValue(forKey: account)
        return errSecSuccess
    }
}

final class ScriptedSensorBackend: SensorOperating {
    var chipInfo = SensorChipSummary(backendModel: 0x9361, chipId: 0x9361, width: 64, height: 80)
    var scriptedCaptures: [SensorCaptureResult] = []
    var scriptedIdentifies: [SensorIdentifyResult] = []
    var openCount = 0
    var closeCount = 0
    private(set) var isOpen = false

    func openSession() -> Result<SensorChipSummary, SensorBackendError> {
        openCount += 1
        isOpen = true
        return .success(chipInfo)
    }

    func waitAndCapture(timeoutMs: UInt32) -> SensorCaptureResult {
        guard !scriptedCaptures.isEmpty else {
            return .timeout
        }
        return scriptedCaptures.removeFirst()
    }

    func waitFingerUp(timeoutMs: UInt32) -> Bool {
        return true
    }

    func identify(pixels: Data, chip: SensorChipSummary, templates: [Data]) -> SensorIdentifyResult {
        guard !scriptedIdentifies.isEmpty else {
            return .noMatch
        }
        return scriptedIdentifies.removeFirst()
    }

    func beginEnrollment(chip: SensorChipSummary) -> SensorEnrollHandle? {
        return nil
    }

    func closeSession() {
        if isOpen {
            closeCount += 1
            isOpen = false
        }
    }
}

@main
struct DaemonCoreTests {
    static func check(_ cond: @autoclosure () throws -> Bool, _ msg: String, line: Int = #line) rethrows {
        if !(try cond()) {
            FileHandle.standardError.write("FAIL (DaemonCoreTests:\(line)): \(msg)\n".data(using: .utf8)!)
            exit(1)
        }
    }

    static func makeFixture(
        isLocked: Bool = true,
        consoleUid: uid_t = 501,
        username: String = "akunai",
        storedPassword: String = "Correct#Pass9",
        liveSystemPassword: String = "Correct#Pass9"
    ) throws -> (URL, TemplateStore, SecretStore, MockPeerValidator, ScriptedSensorBackend, DaemonEngine) {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("xf_daemon_test_\(UUID().uuidString)")
        let tStore = TemplateStore(baseDirectory: tmp)
        _ = try tStore.saveFinger(uid: 501, fingerId: "f1", label: "Right Thumb", templateData: Data([1, 2, 3, 4]))

        let verifier = MockPasswordVerifier()
        verifier.validPasswords[username] = storedPassword
        let kc = InMemoryKeychainBackend()
        let sStore = SecretStore(verifier: verifier, keychain: kc)
        try sStore.saveUnlockPassword(username: username, password: storedPassword)
        // Simulate later password change if liveSystemPassword != storedPassword
        verifier.validPasswords[username] = liveSystemPassword

        let peerVal = MockPeerValidator(
            consoleState: ConsoleSessionState(consoleUid: consoleUid, username: username, isScreenLocked: isLocked)
        )
        let sensor = ScriptedSensorBackend()
        let engine = DaemonEngine(templateStore: tStore, secretStore: sStore, peerValidator: peerVal, sensor: sensor)
        return (tmp, tStore, sStore, peerVal, sensor, engine)
    }

    static func testFourGateUnlockRejectsWhenScreenUnlocked() throws {
        let (tmp, _, _, _, sensor, engine) = try makeFixture(isLocked: false)
        defer { try? FileManager.default.removeItem(at: tmp) }

        sensor.scriptedCaptures = [.captured(Data(repeating: 0xAA, count: 64 * 80))]
        sensor.scriptedIdentifies = [.matched(index: 0, inliers: 18)]

        let peer = PeerInfo(uid: 501, pid: 1234, executablePath: "/Applications/XFinger.app/Contents/MacOS/XFinger", isAuthorizedClient: true)
        let events = engine.runUnlockArmSession(peer: peer, isCancelled: { false })
        check(events.contains(where: { $0.kind == "error" && $0.code == "not_locked" }), "expected not_locked error")
        check(!events.contains(where: { $0.password != nil }), "must never release password when screen is unlocked")
    }

    static func testFourGateUnlockRejectsWrongConsoleUid() throws {
        let (tmp, _, _, _, sensor, engine) = try makeFixture(isLocked: true, consoleUid: 501)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let wrongPeer = PeerInfo(uid: 502, pid: 2222, executablePath: "/Applications/XFinger.app/Contents/MacOS/XFinger", isAuthorizedClient: true)
        let events = engine.runUnlockArmSession(peer: wrongPeer, isCancelled: { false })
        check(events.count == 1 && events[0].code == "unauthorized_peer", "expected unauthorized_peer before opening sensor")
        check(sensor.openCount == 0, "sensor must not even open for wrong UID")
        check(!events.contains(where: { $0.password != nil }), "password must be nil")
    }

    static func testFourGateUnlockDetectsOutdatedPasswordWithoutReleasing() throws {
        let (tmp, _, _, _, sensor, engine) = try makeFixture(
            isLocked: true,
            storedPassword: "OldPassword!1",
            liveSystemPassword: "NewPassword!2"
        )
        defer { try? FileManager.default.removeItem(at: tmp) }

        sensor.scriptedCaptures = [.captured(Data(repeating: 0x55, count: 64 * 80))]
        sensor.scriptedIdentifies = [.matched(index: 0, inliers: 20)]

        let peer = PeerInfo(uid: 501, pid: 1234, executablePath: "/Applications/XFinger.app/Contents/MacOS/XFinger", isAuthorizedClient: true)
        let events = engine.runUnlockArmSession(peer: peer, isCancelled: { false })
        check(events.contains(where: { $0.kind == "error" && $0.code == "password_outdated" }), "expected password_outdated")
        check(!events.contains(where: { $0.password != nil }), "outdated password must never be sent")
    }

    static func testFiveMissBackoffStopsSensor() throws {
        let (tmp, _, _, peerVal, sensor, engine) = try makeFixture(isLocked: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        sensor.scriptedCaptures = Array(repeating: .captured(Data(repeating: 0x33, count: 64 * 80)), count: 5)
        sensor.scriptedIdentifies = Array(repeating: .noMatch, count: 5)

        let peer = PeerInfo(uid: 501, pid: 1234, executablePath: "/Applications/XFinger.app/Contents/MacOS/XFinger", isAuthorizedClient: true)
        let events = engine.runUnlockArmSession(peer: peer, isCancelled: { false })
        check(engine.missCount(for: 501) == 5, "expected 5 misses recorded")
        check(engine.isBackedOff(for: 501) == true, "expected backedOff == true after 5 misses")
        check(sensor.isOpen == false, "sensor session must be closed on backoff")
        check(events.last?.code == "backed_off", "expected backed_off terminal event")

        // Subsequent unlock_arm in same lock cycle refuses immediately without opening sensor
        let prevOpens = sensor.openCount
        let blocked = engine.runUnlockArmSession(peer: peer, isCancelled: { false })
        check(blocked.first?.code == "backed_off", "expected backed_off on retry in same lock cycle")
        check(sensor.openCount == prevOpens, "must not reopen sensor while backed off")

        // Unlocking screen resets miss counter
        peerVal.consoleState = ConsoleSessionState(consoleUid: 501, username: "akunai", isScreenLocked: false)
        engine.noteScreenUnlocked(uid: 501)
        check(engine.missCount(for: 501) == 0 && !engine.isBackedOff(for: 501), "unlock must reset backoff")
    }

    static func testSessionLostDuringS0ixDoesNotCountAsMiss() throws {
        let (tmp, _, _, _, sensor, engine) = try makeFixture(isLocked: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        sensor.scriptedCaptures = [.sessionLost]
        let peer = PeerInfo(uid: 501, pid: 1234, executablePath: "/Applications/XFinger.app/Contents/MacOS/XFinger", isAuthorizedClient: true)
        let events = engine.runUnlockArmSession(peer: peer, isCancelled: { false })
        check(engine.missCount(for: 501) == 0, "S0ix sessionLost must NOT increment missCount")
        check(!engine.isBackedOff(for: 501), "S0ix sessionLost must NOT trigger backoff")
        check(sensor.isOpen == false, "sensor must close cleanly on sessionLost")
        check(events.last?.code == "session_lost", "expected session_lost code")
    }

    static func testRedactedDebugDescriptionNeverContainsPassword() {
        let secret = "Secret#123!"
        let req = XFRequest(op: "password_set", fingerId: nil, label: nil, password: secret)
        let evt = XFEvent(kind: "unlock_secret", password: secret)
        check(!String(describing: req).contains(secret), "XFRequest description leaked password")
        check(!String(reflecting: req).contains(secret), "XFRequest debugDescription leaked password")
        check(!String(describing: evt).contains(secret), "XFEvent description leaked password")
        check(!String(reflecting: evt).contains(secret), "XFEvent debugDescription leaked password")
    }

    static func testTemplateStoreEnforcesMaxFiveFingersAndPermissions() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("xf_tmpl_test_\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmp) }

        let store = TemplateStore(baseDirectory: tmp)
        for idx in 1...5 {
            _ = try store.saveFinger(uid: 501, fingerId: "finger-\(idx)", label: "Finger \(idx)", templateData: Data([UInt8(idx)]))
        }
        try check(store.listFingers(uid: 501).count == 5, "expected 5 fingers stored")

        var caughtMax = false
        do {
            _ = try store.saveFinger(uid: 501, fingerId: "finger-6", label: "Finger 6", templateData: Data([6]))
        } catch TemplateStoreError.maxFingersReached {
            caughtMax = true
        }
        check(caughtMax, "expected 6th finger to throw maxFingersReached")

        let userDir = tmp.appendingPathComponent("501")
        let attrs = try FileManager.default.attributesOfItem(atPath: userDir.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.uint16Value ?? 0
        check((perms & 0o777) == 0o700, "expected directory mode 0700, got \(String(perms, radix: 8))")
    }

    static func main() {
        do {
            try testFourGateUnlockRejectsWhenScreenUnlocked()
            try testFourGateUnlockRejectsWrongConsoleUid()
            try testFourGateUnlockDetectsOutdatedPasswordWithoutReleasing()
            try testFiveMissBackoffStopsSensor()
            try testSessionLostDuringS0ixDoesNotCountAsMiss()
            testRedactedDebugDescriptionNeverContainsPassword()
            try testTemplateStoreEnforcesMaxFiveFingersAndPermissions()
            print("All 7 DaemonCoreTests passed")
        } catch {
            FileHandle.standardError.write("Unexpected error in DaemonCoreTests: \(error)\n".data(using: .utf8)!)
            exit(1)
        }
    }
}
