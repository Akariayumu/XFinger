// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import Darwin
import Foundation

// Mock implementations injected into DaemonEngine & SecretStore for deterministic testing.
final class MockPeerValidator: PeerValidating {
    var consoleState: ConsoleSessionState
    var stubPeer: PeerInfo?
    var onQueryConsoleState: (() -> ConsoleSessionState)?

    init(consoleState: ConsoleSessionState, stubPeer: PeerInfo? = nil) {
        self.consoleState = consoleState
        self.stubPeer = stubPeer
    }

    func validatePeer(fd: Int32) -> PeerInfo? {
        return stubPeer
    }

    func currentConsoleState() -> ConsoleSessionState {
        if let hook = onQueryConsoleState {
            consoleState = hook()
        }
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

final class ScriptedEnrollHandle: SensorEnrollHandle {
    var scriptedSteps: [SensorEnrollStepResult]
    var finalTemplate = Data([0xAA, 0xBB, 0xCC, 0xDD])

    init(steps: [SensorEnrollStepResult]) {
        self.scriptedSteps = steps
    }

    func addSample(pixels: Data) -> SensorEnrollStepResult {
        guard !scriptedSteps.isEmpty else {
            return .failed("unexpected addSample")
        }
        return scriptedSteps.removeFirst()
    }

    func finish() -> Result<Data, SensorBackendError> {
        return .success(finalTemplate)
    }
}

final class ScriptedSensorBackend: SensorOperating {
    var chipInfo = SensorChipSummary(backendModel: 0x9369, chipId: 0x9369, width: 64, height: 80)
    var scriptedCaptures: [SensorCaptureResult] = []
    var scriptedRecaptures: [SensorCaptureResult] = []
    var scriptedIdentifies: [SensorIdentifyResult] = []
    var enrollHandle: SensorEnrollHandle?
    var onWaitFingerUp: (() -> Void)?
    var openCount = 0
    var closeCount = 0
    private(set) var isOpen = false

    func openSession() -> Result<SensorChipSummary, SensorBackendError> {
        openCount += 1
        isOpen = true
        return .success(chipInfo)
    }

    func setCancelToken(_ token: SensorCancelToken) {}

    func waitAndCapture(timeoutMs: UInt32) -> SensorCaptureResult {
        guard !scriptedCaptures.isEmpty else {
            return .timeout
        }
        return scriptedCaptures.removeFirst()
    }

    func recaptureInContact(settleMs: UInt32) -> SensorCaptureResult {
        guard !scriptedRecaptures.isEmpty else {
            return .timeout
        }
        return scriptedRecaptures.removeFirst()
    }

    func waitFingerUp(timeoutMs: UInt32) -> Bool {
        onWaitFingerUp?()
        return true
    }

    func identify(pixels: Data, chip: SensorChipSummary, templates: [Data]) -> SensorIdentifyResult {
        guard !scriptedIdentifies.isEmpty else {
            return .noMatch
        }
        return scriptedIdentifies.removeFirst()
    }

    func beginEnrollment(chip: SensorChipSummary) -> SensorEnrollHandle? {
        return enrollHandle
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
        let engine = DaemonEngine(
            templateStore: tStore,
            secretStore: sStore,
            peerValidator: peerVal,
            sensor: sensor,
            lockTransitionPollUs: 1_000,
            lockTransitionMaxPolls: 5
        )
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

    static func testSystemKeychainBackendRoundTripInExplicitKeychainFile() throws {
        let kcURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("xf_test_\(UUID().uuidString).keychain-db")
        defer { try? FileManager.default.removeItem(at: kcURL) }

        let backend = try SystemKeychainBackend.createTemporaryForTesting(at: kcURL.path, password: "kc-test-password")
        let payload = Data("TestKeychainSecret#99".utf8)
        check(backend.writeSecret(account: "akunai", data: payload) == errSecSuccess, "explicit file keychain write must succeed")
        let updatedPayload = Data("UpdatedKeychainSecret#100".utf8)
        check(backend.writeSecret(account: "akunai", data: updatedPayload) == errSecSuccess, "explicit file keychain overwrite must succeed without errSecDuplicateItem")
        switch backend.readSecret(account: "akunai") {
        case .success(let out):
            check(out == updatedPayload, "explicit file keychain roundtrip payload mismatch")
        case .failure(let st):
            check(false, "explicit file keychain read failed with status \(st.status)")
        }
        check(backend.deleteSecret(account: "akunai") == errSecSuccess, "explicit file keychain delete must succeed")
    }

    static func testSocketServerRejectsUnauthorizedCancelAndAllowsConcurrentStatus() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("xf_srv_\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let sockPath = "/tmp/xf_test_\(UUID().uuidString.prefix(12)).sock"
        defer { unlink(sockPath) }

        let tStore = TemplateStore(baseDirectory: tmp)
        _ = try tStore.saveFinger(uid: 501, fingerId: "f1", label: "Thumb", templateData: Data([1, 2, 3, 4]))
        let verifier = MockPasswordVerifier()
        verifier.validPasswords["akunai"] = "Pass#1"
        let sStore = SecretStore(verifier: verifier, keychain: InMemoryKeychainBackend())
        try sStore.saveUnlockPassword(username: "akunai", password: "Pass#1")

        // Peer validator that marks first client authorized and second client unauthorized
        final class SequencePeerValidator: PeerValidating {
            let lock = NSLock()
            var nextAuthorizedQueue: [Bool] = []
            func validatePeer(fd: Int32) -> PeerInfo? {
                lock.lock()
                let auth = nextAuthorizedQueue.isEmpty ? true : nextAuthorizedQueue.removeFirst()
                lock.unlock()
                return PeerInfo(uid: auth ? 501 : 502, pid: getpid(), executablePath: "/Applications/XFinger.app/Contents/MacOS/XFinger", isAuthorizedClient: auth)
            }
            func currentConsoleState() -> ConsoleSessionState {
                return ConsoleSessionState(consoleUid: 501, username: "akunai", isScreenLocked: true)
            }
        }

        final class BlockingSensor: SensorOperating {
            let started = DispatchSemaphore(value: 0)
            var cancelToken: SensorCancelToken?
            func openSession() -> Result<SensorChipSummary, SensorBackendError> {
                return .success(SensorChipSummary(backendModel: 0x9361, chipId: 0x9361, width: 64, height: 80))
            }
            func setCancelToken(_ token: SensorCancelToken) {
                cancelToken = token
            }
            func waitAndCapture(timeoutMs: UInt32) -> SensorCaptureResult {
                started.signal()
                for _ in 0..<40 {
                    if cancelToken?.isCancelled == true {
                        return .cancelled
                    }
                    usleep(25_000)
                }
                return .captured(Data(repeating: 0xAA, count: 64 * 80))
            }
            func waitFingerUp(timeoutMs: UInt32) -> Bool { return true }
            func identify(pixels: Data, chip: SensorChipSummary, templates: [Data]) -> SensorIdentifyResult {
                return .matched(index: 0, inliers: 12)
            }
            func beginEnrollment(chip: SensorChipSummary) -> SensorEnrollHandle? { return nil }
            func closeSession() {}
        }

        let peerVal = SequencePeerValidator()
        peerVal.nextAuthorizedQueue = [true, false, true, true]
        let blockingSensor = BlockingSensor()
        let server = DaemonSocketServer(
            socketPath: sockPath,
            templateStore: tStore,
            secretStore: sStore,
            peerValidator: peerVal,
            customSensor: blockingSensor
        )
        try server.startListening()
        defer { server.stopListening() }

        func sendOneShot(_ op: String) -> XFEvent? {
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else { return nil }
            defer { close(fd) }
            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let bytes = Array(sockPath.utf8CString)
            withUnsafeMutablePointer(to: &addr.sun_path) { sunPtr in
                let raw = UnsafeMutableRawPointer(sunPtr).assumingMemoryBound(to: CChar.self)
                for (i, b) in bytes.enumerated() { raw[i] = b }
            }
            let rc = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
            }
            guard rc == 0 else { return nil }
            let msg = "{\"op\":\"\(op)\"}\n"
            _ = msg.withCString { Darwin.send(fd, $0, strlen($0), 0) }
            var buf = [UInt8](repeating: 0, count: 4096)
            let n = Darwin.recv(fd, &buf, buf.count, 0)
            guard n > 0, let line = Data(buf.prefix(n)).split(separator: 0x0A).first else { return nil }
            return try? JSONDecoder().decode(XFEvent.self, from: Data(line))
        }

        // 1. Start authorized unlock_arm in background
        var armEvents: [XFEvent] = []
        let armDone = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            if let evt = sendOneShot("unlock_arm") {
                armEvents.append(evt)
            }
            armDone.signal()
        }
        check(blockingSensor.started.wait(timeout: .now() + 2.0) == .success, "unlock_arm should enter waitAndCapture")

        // 2. Unauthorized peer sends "cancel" -> MUST be rejected with unauthorized_peer and NOT cancel unlock_arm!
        let unauthReply = sendOneShot("cancel")
        check(unauthReply?.code == "unauthorized_peer", "unauthenticated cancel must return unauthorized_peer")
        check(blockingSensor.cancelToken?.isCancelled == false, "unauthenticated cancel must NOT cancel active sensor token")

        // 3. Authorized "list_fingers" completes immediately (< 200ms) while sensorQueue is busy!
        let t0 = Date()
        let listReply = sendOneShot("list_fingers")
        let elapsed = Date().timeIntervalSince(t0)
        check(listReply?.kind == "fingers" && listReply?.fingers?.count == 1, "list_fingers should succeed concurrently")
        check(elapsed < 0.3, "list_fingers must not block behind sensorQueue (took \(elapsed)s)")

        // 4. Authorized "cancel" cleanly cancels active unlock_arm
        let authCancel = sendOneShot("cancel")
        check(authCancel?.kind == "ok", "authorized cancel must return ok")
        check(armDone.wait(timeout: .now() + 2.0) == .success, "cancelled unlock_arm should exit promptly")
        check(armEvents.isEmpty, "cancelled unlock_arm must not release unlock_secret")
    }

    static func testSystemPeerValidatorLivePidAndRequirementPinning() throws {
        let req = SystemPeerValidator.codeSigningRequirementString(certCN: "XFinger Dev Signing")
        check(!req.contains("anchor trusted"), "requirement must pin leaf CN without broad anchor trusted bypass")
        check(req == "certificate leaf[subject.CN] = \"XFinger Dev Signing\"", "unexpected requirement string: \(req)")

        var fds: [Int32] = [-1, -1]
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0, "socketpair must succeed")
        defer {
            close(fds[0])
            close(fds[1])
        }
        let selfExec = CommandLine.arguments[0]
        let validator = SystemPeerValidator(expectedAppPath: selfExec, certCN: "XFinger Dev Signing")
        let info = validator.validatePeer(fd: fds[0])
        check(info != nil, "validatePeer should resolve live socketpair peer")
        check(info?.pid == getpid(), "validatePeer should report live peer PID")
        check(info?.isAuthorizedClient == false, "unsigned test binary must NOT be authorized for XFinger Dev Signing")
    }

    static func testEnrollSessionEmitsPostLiftReadyPromptBetweenTouches() throws {
        let (tmp, _, _, _, sensor, engine) = try makeFixture(isLocked: false)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let total = XFingerConstants.enrollStages
        var trace: [String] = []
        let frame = Data(repeating: 0x77, count: 64 * 80)
        // 1 accepted + 1 retry + (total - 1) remaining accepted = total + 1 captures
        sensor.scriptedCaptures = Array(repeating: .captured(frame), count: total + 1)
        var steps: [SensorEnrollStepResult] = [.accepted(completed: 1), .retry(reason: "low_quality", completed: 1)]
        for s in 2...total {
            steps.append(.accepted(completed: s))
        }
        sensor.enrollHandle = ScriptedEnrollHandle(steps: steps)
        sensor.onWaitFingerUp = {
            trace.append("finger_up")
        }

        let peer = PeerInfo(uid: 501, pid: 1234, executablePath: "/Applications/XFinger.app/Contents/MacOS/XFinger", isAuthorizedClient: true)
        let req = XFRequest(op: "enroll_start", label: "右手拇指", password: "Correct#Pass9")
        var events: [XFEvent] = []
        engine.runEnrollSession(request: req, peer: peer, isCancelled: { false }) { evt in
            trace.append("\(evt.kind):\(evt.stage ?? -1):\(evt.message ?? "")")
            events.append(evt)
            return true
        }

        check(events.last?.kind == "ok", "expected enrollment completion ok event")
        let upIndices = trace.enumerated().compactMap { $0.element == "finger_up" ? $0.offset : nil }
        check(upIndices.count == total, "expected \(total) waitFingerUp calls (stages 1..\(total - 1) + 1 retry, no redundant wait after final stage), got \(upIndices.count)")
        for idx in upIndices {
            check(idx + 1 < trace.count, "expected prompt event after finger_up at \(idx)")
            let nextEntry = trace[idx + 1]
            check(nextEntry.hasPrefix("enroll_progress:"), "expected enroll_progress ready prompt right after finger_up, got \(nextEntry)")
            check(!nextEntry.contains("抬起") || nextEntry.contains("轻触"), "post-lift prompt must instruct user to touch again, got \(nextEntry)")
        }
    }

    static func testEnrollSessionRecoversTransientIoErrorWithoutLosingProgress() throws {
        let (tmp, _, _, _, sensor, engine) = try makeFixture(isLocked: false)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let total = XFingerConstants.enrollStages
        let frame = Data(repeating: 0x66, count: 64 * 80)
        var captures = Array(repeating: SensorCaptureResult.captured(frame), count: 3)
        captures.append(.ioError("hardware/IO error"))
        captures.append(contentsOf: Array(repeating: SensorCaptureResult.captured(frame), count: total - 3))
        sensor.scriptedCaptures = captures
        sensor.enrollHandle = ScriptedEnrollHandle(steps: (1...total).map { .accepted(completed: $0) })

        let peer = PeerInfo(uid: 501, pid: 1234, executablePath: "/Applications/XFinger.app/Contents/MacOS/XFinger", isAuthorizedClient: true)
        let req = XFRequest(op: "enroll_start", label: "左手食指", password: "Correct#Pass9")
        var events: [XFEvent] = []
        engine.runEnrollSession(request: req, peer: peer, isCancelled: { false }) { evt in
            events.append(evt)
            return true
        }

        check(events.last?.kind == "ok", "transient sensor IO error must self-recover and complete enrollment without aborting, got \(String(describing: events.last))")
        check(sensor.openCount == 2, "expected initial open + 1 recovery reopen, got \(sensor.openCount)")
        check(!events.contains(where: { $0.kind == "error" }), "must not emit terminal error on recoverable transient IO error")
    }

    static func testUnlockArmInContactBurstMatchesSecondFrameAndPersistsLearnedTemplate() throws {
        let (tmp, tStore, _, _, sensor, engine) = try makeFixture(isLocked: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let frame = Data(repeating: 0x88, count: 64 * 80)
        let enrichedData = Data([0xDE, 0xAD, 0xBE, 0xEF, 0x42])
        var fingerUpCalled = false
        sensor.onWaitFingerUp = { fingerUpCalled = true }
        sensor.scriptedCaptures = [.captured(frame)]
        sensor.scriptedRecaptures = [.captured(frame)]
        sensor.scriptedIdentifies = [
            .noMatch,
            .matched(index: 0, inliers: 15, learnedTemplate: enrichedData),
        ]

        let peer = PeerInfo(uid: 501, pid: 1234, executablePath: "/Applications/XFinger.app/Contents/MacOS/XFinger", isAuthorizedClient: true)
        let events = engine.runUnlockArmSession(peer: peer, isCancelled: { false })
        check(
            events.contains(where: { $0.kind == "unlock_secret" && $0.password == "Correct#Pass9" }),
            "in-contact burst frame #2 must unlock immediately without requiring finger lift"
        )
        check(engine.missCount(for: 501) == 0, "matching on burst frame #2 must record 0 misses")
        check(!fingerUpCalled, "must not wait for finger up when burst frame #2 matches")
        let saved = try tStore.loadTemplates(uid: 501)
        check(saved.first?.data == enrichedData, "adaptive learned template must be persisted atomically")
    }

    static func testUnlockArmWaitsForDelayedConsoleLockTransition() throws {
        let (tmp, _, _, peerVal, sensor, engine) = try makeFixture(isLocked: false)
        defer { try? FileManager.default.removeItem(at: tmp) }

        // Simulate macOS Sequoia loginwindow posting com.apple.screenIsLocked ~170ms before
        // LockScreen sets _SLSSessionIDSetScreenLockWindowID / IOConsoleUsers["CGSSessionScreenIsLocked"]:
        // first 3 queries return isScreenLocked == false, then flip to true!
        var queries = 0
        peerVal.onQueryConsoleState = {
            queries += 1
            let locked = (queries >= 4)
            if !locked {
                check(sensor.openCount == 0, "sensor must NEVER open before console screen lock is confirmed")
            }
            return ConsoleSessionState(consoleUid: 501, username: "akunai", isScreenLocked: locked)
        }

        sensor.scriptedCaptures = [.captured(Data(repeating: 0xAA, count: 64 * 80))]
        sensor.scriptedIdentifies = [.matched(index: 0, inliers: 18)]

        let peer = PeerInfo(uid: 501, pid: 1234, executablePath: "/Applications/XFinger.app/Contents/MacOS/XFinger", isAuthorizedClient: true)
        let events = engine.runUnlockArmSession(peer: peer, isCancelled: { false })
        check(
            events.contains(where: { $0.kind == "unlock_secret" && $0.password == "Correct#Pass9" }),
            "unlock_arm must wait across lock-transition lag and succeed once console reports locked, got \(events)"
        )
        check(sensor.openCount == 1, "expected sensor opened once after lock settled, got \(sensor.openCount)")
    }

    static func testUnlockArmRecoversTransientIoErrorWithoutCountingMiss() throws {
        let (tmp, _, _, _, sensor, engine) = try makeFixture(isLocked: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        sensor.scriptedCaptures = [
            .ioError("hardware/IO error"),
            .captured(Data(repeating: 0xCC, count: 64 * 80)),
        ]
        sensor.scriptedIdentifies = [.matched(index: 0, inliers: 16)]

        let peer = PeerInfo(uid: 501, pid: 1234, executablePath: "/Applications/XFinger.app/Contents/MacOS/XFinger", isAuthorizedClient: true)
        let events = engine.runUnlockArmSession(peer: peer, isCancelled: { false })
        check(
            events.contains(where: { $0.kind == "unlock_secret" && $0.password == "Correct#Pass9" }),
            "transient sensor IO error during unlock_arm must reopen session and succeed, got \(events)"
        )
        check(sensor.openCount == 2, "expected initial open + 1 recovery reopen, got \(sensor.openCount)")
        check(engine.missCount(for: 501) == 0, "transient IO error must NOT count as finger miss")
    }

    static func testEnrollSessionAutoRecapturesInitialLightTouchAndHandlesTooFar() throws {
        let (tmp, _, _, _, sensor, engine) = try makeFixture(isLocked: false)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let total = XFingerConstants.enrollStages
        let frame = Data(repeating: 0x99, count: 64 * 80)
        sensor.scriptedCaptures = Array(repeating: .captured(frame), count: total + 1)
        sensor.scriptedRecaptures = [.captured(frame)]
        var steps: [SensorEnrollStepResult] = [
            .retry(reason: "low_quality", completed: 0),
            .accepted(completed: 1),
            .retry(reason: "too_far", completed: 1),
        ]
        for s in 2...total {
            steps.append(.accepted(completed: s))
        }
        sensor.enrollHandle = ScriptedEnrollHandle(steps: steps)

        let peer = PeerInfo(uid: 501, pid: 1234, executablePath: "/Applications/XFinger.app/Contents/MacOS/XFinger", isAuthorizedClient: true)
        let req = XFRequest(op: "enroll_start", label: "右手拇指", password: "Correct#Pass9")
        var events: [XFEvent] = []
        engine.runEnrollSession(request: req, peer: peer, isCancelled: { false }) { evt in
            events.append(evt)
            return true
        }

        check(events.last?.kind == "ok", "expected enrollment completion")
        check(!events.contains(where: { $0.code == "low_quality" }), "in-contact recapture should absorb initial light touch without prompting lift")
        check(events.contains(where: { $0.code == "too_far" }), "expected too_far guidance event on large jump")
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
            try testSystemKeychainBackendRoundTripInExplicitKeychainFile()
            try testSocketServerRejectsUnauthorizedCancelAndAllowsConcurrentStatus()
            try testSystemPeerValidatorLivePidAndRequirementPinning()
            try testEnrollSessionEmitsPostLiftReadyPromptBetweenTouches()
            try testEnrollSessionRecoversTransientIoErrorWithoutLosingProgress()
            try testUnlockArmWaitsForDelayedConsoleLockTransition()
            try testUnlockArmRecoversTransientIoErrorWithoutCountingMiss()
            try testUnlockArmInContactBurstMatchesSecondFrameAndPersistsLearnedTemplate()
            try testEnrollSessionAutoRecapturesInitialLightTouchAndHandlesTooFar()
            print("All 16 DaemonCoreTests passed")
        } catch {
            FileHandle.standardError.write("Unexpected error in DaemonCoreTests: \(error)\n".data(using: .utf8)!)
            exit(1)
        }
    }
}
