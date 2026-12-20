// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import Darwin
import Foundation
import XFTE3600Core

public struct SensorChipSummary: Equatable {
    public let backendModel: UInt16
    public let chipId: UInt16
    public let width: UInt16
    public let height: UInt16

    public init(backendModel: UInt16, chipId: UInt16, width: UInt16, height: UInt16) {
        self.backendModel = backendModel
        self.chipId = chipId
        self.width = width
        self.height = height
    }

    public var displayName: String {
        return String(format: "FocalTech 0x%04X (%ux%u)", chipId, width, height)
    }
}

public enum SensorBackendError: Error, Equatable {
    case hardwareUnavailable
    case firmwareMissing
    case internalError
}

public enum SensorCaptureResult: Equatable {
    case captured(Data)
    case timeout
    case sessionLost
    case cancelled
    case ioError(String)
}

public enum SensorIdentifyResult: Equatable {
    case matched(index: Int, inliers: UInt32, learnedTemplate: Data? = nil)
    case noMatch
    case lowQuality
    case error(String)
}

public enum SensorEnrollStepResult: Equatable {
    case accepted(completed: Int)
    case retry(reason: String, completed: Int)
    case failed(String)
}

public final class SensorCancelToken {
    public let rawPointer: UnsafeMutablePointer<Int32>

    public init() {
        rawPointer = UnsafeMutablePointer<Int32>.allocate(capacity: 1)
        rawPointer.initialize(to: 0)
    }

    deinit {
        rawPointer.deinitialize(count: 1)
        rawPointer.deallocate()
    }

    public func cancel() {
        xf_cancel_flag_set(rawPointer)
    }

    public var isCancelled: Bool {
        return xf_cancel_flag_get(rawPointer) != 0
    }
}

public protocol SensorEnrollHandle: AnyObject {
    func addSample(pixels: Data) -> SensorEnrollStepResult
    func finish() -> Result<Data, SensorBackendError>
}

public protocol SensorOperating: AnyObject {
    func setCancelToken(_ token: SensorCancelToken)
    func openSession() -> Result<SensorChipSummary, SensorBackendError>
    func waitAndCapture(timeoutMs: UInt32) -> SensorCaptureResult
    func recaptureInContact(settleMs: UInt32) -> SensorCaptureResult
    func waitFingerUp(timeoutMs: UInt32) -> Bool
    func identify(pixels: Data, chip: SensorChipSummary, templates: [Data]) -> SensorIdentifyResult
    func lastProbeFeatures() -> UInt32
    func lastMatchSummary() -> String
    func beginEnrollment(chip: SensorChipSummary) -> SensorEnrollHandle?
    func closeSession()
}

public extension SensorOperating {
    func recaptureInContact(settleMs: UInt32) -> SensorCaptureResult {
        return .timeout
    }

    func lastProbeFeatures() -> UInt32 {
        return 160
    }

    func lastMatchSummary() -> String {
        return ""
    }
}

private final class LibFte3600EnrollHandle: SensorEnrollHandle {
    private var ptr: OpaquePointer?

    init?(chip: SensorChipSummary) {
        var info = xf_sensor_info_t(
            backend_model: chip.backendModel,
            chip_id: chip.chipId,
            width: chip.width,
            height: chip.height,
            spi_calls: 0
        )
        var out: OpaquePointer?
        let stages = UInt32(XFingerConstants.enrollStages)
        guard xf_core_enroll_begin_stages(&info, stages, &out) == XF_OK.rawValue, let valid = out else {
            return nil
        }
        self.ptr = valid
    }

    deinit {
        if let p = ptr {
            xf_core_enroll_free(p)
        }
    }

    func addSample(pixels: Data) -> SensorEnrollStepResult {
        guard let p = ptr else { return .failed("enrollment closed") }
        var completed: UInt32 = 0
        let rc = pixels.withUnsafeBytes { rawBuf -> Int32 in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return XF_ERR_ARGS.rawValue
            }
            return xf_core_enroll_step(p, base, rawBuf.count, &completed)
        }
        if rc == XF_OK.rawValue {
            return .accepted(completed: Int(completed))
        }
        if rc == XF_ERR_LOW_QUALITY.rawValue {
            return .retry(reason: "low_quality", completed: Int(completed))
        }
        if rc == XF_ERR_DUPLICATE.rawValue {
            return .retry(reason: "duplicate", completed: Int(completed))
        }
        if rc == XF_ERR_TOO_FAR.rawValue {
            return .retry(reason: "too_far", completed: Int(completed))
        }
        return .failed(String(cString: xf_core_error_string(rc)))
    }

    func finish() -> Result<Data, SensorBackendError> {
        guard let p = ptr else { return .failure(.internalError) }
        var buf = Data(count: 240000)
        var outLen: Int = 0
        let rc = buf.withUnsafeMutableBytes { rawBuf -> Int32 in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return XF_ERR_ARGS.rawValue
            }
            return xf_core_enroll_finish(p, base, rawBuf.count, &outLen)
        }
        guard rc == XF_OK.rawValue, outLen > 0 else {
            return .failure(.internalError)
        }
        buf.removeSubrange(outLen..<buf.count)
        return .success(buf)
    }
}

public final class LibFte3600SensorBackend: SensorOperating {
    private let firmwareDir: String
    private var session: OpaquePointer?
    private var cachedChip: SensorChipSummary?
    private var activeToken = SensorCancelToken()
    private var lastStats = xf_identify_stats_t()

    public init(firmwareDir: String = XFingerConstants.firmwareDir) {
        self.firmwareDir = firmwareDir
    }

    deinit {
        closeSession()
    }

    public func setCancelToken(_ token: SensorCancelToken) {
        activeToken = token
    }

    public func openSession() -> Result<SensorChipSummary, SensorBackendError> {
        closeSession()
        let token = activeToken
        if token.isCancelled {
            return .failure(.hardwareUnavailable)
        }
        var out: OpaquePointer?
        let rc = firmwareDir.withCString { cFwDir in
            xf_core_open_iokit(cFwDir, token.rawPointer, &out)
        }
        guard rc == XF_OK.rawValue, let valid = out else {
            if rc == XF_ERR_FIRMWARE.rawValue {
                return .failure(.firmwareMissing)
            }
            return .failure(.hardwareUnavailable)
        }
        var info = xf_sensor_info_t()
        guard xf_core_get_info(valid, &info) == XF_OK.rawValue else {
            xf_core_close(valid)
            return .failure(.internalError)
        }
        session = valid
        let summary = SensorChipSummary(
            backendModel: info.backend_model,
            chipId: info.chip_id,
            width: info.width,
            height: info.height
        )
        cachedChip = summary
        return .success(summary)
    }

    public func waitAndCapture(timeoutMs: UInt32) -> SensorCaptureResult {
        guard let s = session, let chip = cachedChip else {
            return .ioError("session not open")
        }
        let cap = Int(chip.width) * Int(chip.height)
        var pixels = Data(count: cap)
        var outLen: Int = 0
        let rc = pixels.withUnsafeMutableBytes { rawBuf -> Int32 in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return XF_ERR_ARGS.rawValue
            }
            return xf_core_wait_and_capture(s, timeoutMs, base, cap, &outLen)
        }
        switch rc {
        case XF_OK.rawValue:
            if outLen < pixels.count {
                pixels.removeSubrange(outLen..<pixels.count)
            }
            return .captured(pixels)
        case XF_ERR_TIMEOUT.rawValue:
            return .timeout
        case XF_ERR_SESSION_LOST.rawValue:
            return .sessionLost
        case XF_ERR_CANCELLED.rawValue:
            return .cancelled
        default:
            return .ioError(String(cString: xf_core_error_string(rc)))
        }
    }

    public func recaptureInContact(settleMs: UInt32) -> SensorCaptureResult {
        guard let s = session, let chip = cachedChip else {
            return .ioError("session not open")
        }
        let cap = Int(chip.width) * Int(chip.height)
        var pixels = Data(count: cap)
        var outLen: Int = 0
        let rc = pixels.withUnsafeMutableBytes { rawBuf -> Int32 in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return XF_ERR_ARGS.rawValue
            }
            return xf_core_recapture_in_contact(s, settleMs, base, cap, &outLen)
        }
        switch rc {
        case XF_OK.rawValue:
            if outLen < pixels.count {
                pixels.removeSubrange(outLen..<pixels.count)
            }
            return .captured(pixels)
        case XF_ERR_TIMEOUT.rawValue:
            return .timeout
        case XF_ERR_SESSION_LOST.rawValue:
            return .sessionLost
        case XF_ERR_CANCELLED.rawValue:
            return .cancelled
        default:
            return .ioError(String(cString: xf_core_error_string(rc)))
        }
    }

    public func waitFingerUp(timeoutMs: UInt32) -> Bool {
        guard let s = session else { return false }
        return xf_core_wait_finger_up(s, timeoutMs) == XF_OK.rawValue
    }

    public func lastProbeFeatures() -> UInt32 {
        return lastStats.probe_features
    }

    public func lastMatchSummary() -> String {
        return "feat=\(lastStats.probe_features) mut=\(lastStats.best_mutual) inl=\(lastStats.best_inliers)"
    }

    public func identify(pixels: Data, chip: SensorChipSummary, templates: [Data]) -> SensorIdentifyResult {
        guard !templates.isEmpty else { return .noMatch }
        var info = xf_sensor_info_t(
            backend_model: chip.backendModel,
            chip_id: chip.chipId,
            width: chip.width,
            height: chip.height,
            spi_calls: 0
        )
        var matchedIdx: Int32 = -1
        var stats = xf_identify_stats_t()
        var learnedBuf = Data(count: 240000)
        var learnedLen: Int = 0

        let nsDatas = templates.map { $0 as NSData }
        var ptrs: [UnsafePointer<UInt8>?] = nsDatas.map { $0.bytes.assumingMemoryBound(to: UInt8.self) }
        var lens: [Int] = nsDatas.map { $0.length }

        let rc = pixels.withUnsafeBytes { rawPix -> Int32 in
            guard let pixBase = rawPix.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return XF_ERR_ARGS.rawValue
            }
            return learnedBuf.withUnsafeMutableBytes { rawLearn -> Int32 in
                let learnBase = rawLearn.baseAddress?.assumingMemoryBound(to: UInt8.self)
                let learnCap = rawLearn.count
                return ptrs.withUnsafeMutableBufferPointer { ptrBuf in
                    lens.withUnsafeMutableBufferPointer { lenBuf in
                        xf_core_identify_and_learn(
                            &info,
                            pixBase,
                            rawPix.count,
                            ptrBuf.baseAddress,
                            lenBuf.baseAddress,
                            templates.count,
                            &matchedIdx,
                            &stats,
                            learnBase,
                            learnCap,
                            &learnedLen
                        )
                    }
                }
            }
        }
        lastStats = stats
        switch rc {
        case XF_OK.rawValue where matchedIdx >= 0:
            var learnedOut: Data?
            if learnedLen > 0 && learnedLen <= learnedBuf.count {
                learnedBuf.removeSubrange(learnedLen..<learnedBuf.count)
                learnedOut = learnedBuf
            }
            return .matched(index: Int(matchedIdx), inliers: stats.best_inliers, learnedTemplate: learnedOut)
        case XF_ERR_NO_MATCH.rawValue:
            return .noMatch
        case XF_ERR_LOW_QUALITY.rawValue:
            return .lowQuality
        default:
            return .error(String(cString: xf_core_error_string(rc)))
        }
    }

    public func beginEnrollment(chip: SensorChipSummary) -> SensorEnrollHandle? {
        return LibFte3600EnrollHandle(chip: chip)
    }

    public func closeSession() {
        if let s = session {
            xf_core_close(s)
            session = nil
        }
    }
}

public final class DaemonEngine {
    private let templateStore: TemplateStore
    private let secretStore: SecretStore
    private let peerValidator: PeerValidating
    private let sensor: SensorOperating
    private let lockTransitionPollUs: UInt32
    private let lockTransitionMaxPolls: Int

    private let stateLock = NSLock()
    private var missesByUid: [uid_t: Int] = [:]
    private var lastKnownChip: SensorChipSummary?

    public init(
        templateStore: TemplateStore,
        secretStore: SecretStore,
        peerValidator: PeerValidating,
        sensor: SensorOperating,
        lockTransitionPollUs: UInt32 = 50_000,
        lockTransitionMaxPolls: Int = 30
    ) {
        self.templateStore = templateStore
        self.secretStore = secretStore
        self.peerValidator = peerValidator
        self.sensor = sensor
        self.lockTransitionPollUs = lockTransitionPollUs
        self.lockTransitionMaxPolls = lockTransitionMaxPolls
    }

    public func missCount(for uid: uid_t) -> Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return missesByUid[uid] ?? 0
    }

    public func isBackedOff(for uid: uid_t) -> Bool {
        return missCount(for: uid) >= XFingerConstants.maxMissesPerLock
    }

    public func noteScreenUnlocked(uid: uid_t) {
        stateLock.lock()
        missesByUid[uid] = 0
        stateLock.unlock()
    }

    private func recordMiss(for uid: uid_t) -> Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        let next = (missesByUid[uid] ?? 0) + 1
        missesByUid[uid] = next
        return next
    }

    private func authorizeConsolePeer(_ peer: PeerInfo) -> Result<(uid: uid_t, username: String, isLocked: Bool), XFEvent> {
        guard peer.isAuthorizedClient else {
            return .failure(XFEvent(kind: "error", code: "unauthorized_peer", message: "Untrusted client binary or signature"))
        }
        let console = peerValidator.currentConsoleState()
        guard let consoleUid = console.consoleUid, let username = console.username, peer.uid == consoleUid else {
            return .failure(XFEvent(kind: "error", code: "unauthorized_peer", message: "Peer UID does not match active console user"))
        }
        if !console.isScreenLocked {
            noteScreenUnlocked(uid: consoleUid)
        }
        return .success((consoleUid, username, console.isScreenLocked))
    }

    public func checkAuthorizedConsolePeer(_ peer: PeerInfo) -> XFEvent? {
        switch authorizeConsolePeer(peer) {
        case .success:
            return nil
        case .failure(let errEvt):
            return errEvt
        }
    }

    private func cachedChipSummary() -> SensorChipSummary? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return lastKnownChip
    }

    private func setCachedChipSummary(_ chip: SensorChipSummary) {
        stateLock.lock()
        lastKnownChip = chip
        stateLock.unlock()
    }

    public var hasCachedChip: Bool {
        return cachedChipSummary() != nil
    }

    public func probeSensorChipIfNeeded() {
        guard cachedChipSummary() == nil else { return }
        if case .success(let chip) = sensor.openSession() {
            setCachedChipSummary(chip)
            sensor.closeSession()
        }
    }

    public func handleSimpleRequest(_ req: XFRequest, peer: PeerInfo, probeSensorIfIdle: Bool = true) -> XFEvent {
        let auth = authorizeConsolePeer(peer)
        guard case .success(let ctx) = auth else {
            if case .failure(let errEvt) = auth { return errEvt }
            return XFEvent(kind: "error", code: "unauthorized_peer")
        }

        switch req.op {
        case "status":
            let fingers = (try? templateStore.listFingers(uid: ctx.uid)) ?? []
            let hasPw = secretStore.hasStoredPassword(username: ctx.username)
            if probeSensorIfIdle {
                probeSensorChipIfNeeded()
            }
            let chip = cachedChipSummary()
            return XFEvent(
                kind: "status",
                fingers: fingers,
                sensorPresent: chip != nil,
                chipName: chip?.displayName,
                passwordConfigured: hasPw,
                backedOff: isBackedOff(for: ctx.uid)
            )

        case "list_fingers":
            let fingers = (try? templateStore.listFingers(uid: ctx.uid)) ?? []
            return XFEvent(kind: "fingers", fingers: fingers)

        case "password_check":
            guard let pw = req.password, secretStore.verifySystemPassword(username: ctx.username, password: pw) else {
                return XFEvent(kind: "error", code: "invalid_password", message: "Incorrect login password")
            }
            return XFEvent(kind: "ok", passwordConfigured: secretStore.hasStoredPassword(username: ctx.username))

        case "password_set":
            guard let pw = req.password else {
                return XFEvent(kind: "error", code: "invalid_password", message: "Missing password")
            }
            do {
                try secretStore.saveUnlockPassword(username: ctx.username, password: pw)
                return XFEvent(kind: "ok", passwordConfigured: true)
            } catch SecretStoreError.invalidCredentials {
                return XFEvent(kind: "error", code: "invalid_password", message: "Password rejected by OpenDirectory")
            } catch {
                return XFEvent(kind: "error", code: "keychain_error", message: "Failed to store password in System keychain")
            }

        case "password_clear":
            guard let pw = req.password, secretStore.verifySystemPassword(username: ctx.username, password: pw) else {
                return XFEvent(kind: "error", code: "invalid_password", message: "Confirm your current password first")
            }
            try? secretStore.clearUnlockPassword(username: ctx.username)
            return XFEvent(kind: "ok", passwordConfigured: false)

        case "rename_finger":
            guard let fid = req.fingerId, let label = req.label else {
                return XFEvent(kind: "error", code: "invalid_args", message: "Missing fingerId or label")
            }
            do {
                try templateStore.renameFinger(uid: ctx.uid, fingerId: fid, newLabel: label)
                return XFEvent(kind: "ok", fingers: try? templateStore.listFingers(uid: ctx.uid))
            } catch {
                return XFEvent(kind: "error", code: "store_error", message: "Failed to rename finger")
            }

        case "delete_finger":
            guard let pw = req.password, secretStore.verifySystemPassword(username: ctx.username, password: pw) else {
                return XFEvent(kind: "error", code: "invalid_password", message: "Enter your login password to delete an enrolled finger")
            }
            guard let fid = req.fingerId else {
                return XFEvent(kind: "error", code: "invalid_args", message: "Missing fingerId")
            }
            do {
                try templateStore.deleteFinger(uid: ctx.uid, fingerId: fid)
                return XFEvent(kind: "ok", fingers: try? templateStore.listFingers(uid: ctx.uid))
            } catch {
                return XFEvent(kind: "error", code: "store_error", message: "Failed to delete finger")
            }

        default:
            return XFEvent(kind: "error", code: "unknown_op", message: "Unsupported operation: \(req.op)")
        }
    }

    private func logUnlock(_ message: String) {
        if let data = "[xfingerd] unlock: \(message)\n".data(using: .utf8) {
            FileHandle.standardError.write(data)
        }
    }

    private func matchTouchBurst(
        initialPixels: Data,
        chip: SensorChipSummary,
        templates: [Data],
        isCancelled: () -> Bool
    ) -> (result: SensorIdentifyResult, framesTried: Int, summary: String) {
        let first = sensor.identify(pixels: initialPixels, chip: chip, templates: templates)
        var bestFeatures = sensor.lastProbeFeatures()
        var bestSummary = sensor.lastMatchSummary()
        switch first {
        case .matched, .error:
            return (first, 1, bestSummary)
        case .noMatch, .lowQuality:
            break
        }

        var sawValidQuality = (first == .noMatch && bestFeatures >= 55)
        var framesTried = 1
        for _ in 2...3 {
            if isCancelled() { break }
            guard case .captured(var extraPixels) = sensor.recaptureInContact(settleMs: 35) else {
                break
            }
            defer { extraPixels.resetBytes(in: 0..<extraPixels.count) }
            framesTried += 1
            let nextRes = sensor.identify(pixels: extraPixels, chip: chip, templates: templates)
            let feat = sensor.lastProbeFeatures()
            let sum = sensor.lastMatchSummary()
            if feat >= bestFeatures {
                bestFeatures = feat
                bestSummary = sum
            }
            switch nextRes {
            case .matched, .error:
                return (nextRes, framesTried, sum)
            case .noMatch:
                if feat >= 55 {
                    sawValidQuality = true
                }
            case .lowQuality:
                break
            }
        }
        return (sawValidQuality ? .noMatch : .lowQuality, framesTried, bestSummary)
    }

    public func runUnlockArmSession(
        peer: PeerInfo,
        isCancelled: () -> Bool,
        onEvent: ((XFEvent) -> Bool)? = nil
    ) -> [XFEvent] {
        var emitted: [XFEvent] = []
        func emit(_ e: XFEvent) -> Bool {
            emitted.append(e)
            return onEvent?(e) ?? true
        }

        // Gate 1 & Gate 3: Peer UID == console UID AND peer binary signature authorized
        var auth = authorizeConsolePeer(peer)
        guard case .success(var ctx) = auth else {
            if case .failure(let errEvt) = auth { _ = emit(errEvt) }
            return emitted
        }

        // macOS Sequoia loginwindow posts com.apple.screenIsLocked ~170-350ms BEFORE
        // LockScreen updates IOConsoleUsers["CGSSessionScreenIsLocked"]. Wait boundedly
        // BEFORE opening the sensor so Gate 2 never races the lock transition.
        if !ctx.isLocked {
            var poll = 0
            while poll < lockTransitionMaxPolls && !isCancelled() {
                if lockTransitionPollUs > 0 {
                    usleep(lockTransitionPollUs)
                }
                poll += 1
                auth = authorizeConsolePeer(peer)
                guard case .success(let latestCtx) = auth else {
                    if case .failure(let errEvt) = auth { _ = emit(errEvt) }
                    return emitted
                }
                ctx = latestCtx
                if ctx.isLocked {
                    logUnlock("console lock settled after \(poll) poll(s)")
                    break
                }
            }
        }

        // Gate 2 (initial check): Screen must be locked before opening sensor
        guard ctx.isLocked else {
            logUnlock("rejected: screen is not locked")
            _ = emit(XFEvent(kind: "error", code: "not_locked", message: "Screen is not locked"))
            return emitted
        }

        // Gate 4: Backoff check (< 5 misses in current lock cycle)
        if isBackedOff(for: ctx.uid) {
            logUnlock("rejected: backed off for uid=\(ctx.uid)")
            _ = emit(XFEvent(kind: "error", backedOff: true, code: "backed_off", message: "Too many unrecognized touches; enter password"))
            return emitted
        }

        guard let loaded = try? templateStore.loadTemplates(uid: ctx.uid), !loaded.isEmpty else {
            logUnlock("rejected: no enrolled templates for uid=\(ctx.uid)")
            _ = emit(XFEvent(kind: "error", code: "no_templates", message: "No enrolled fingerprints"))
            return emitted
        }

        let tOpen0 = DispatchTime.now().uptimeNanoseconds
        guard case .success(let chip) = sensor.openSession() else {
            logUnlock("sensor.openSession() failed")
            _ = emit(XFEvent(kind: "error", code: "sensor_unavailable", message: "Fingerprint sensor unavailable"))
            return emitted
        }
        let openMs = Double(DispatchTime.now().uptimeNanoseconds - tOpen0) / 1_000_000.0
        logUnlock("armed \(chip.displayName) in \(String(format: "%.1f", openMs)) ms (templates=\(loaded.count))")
        setCachedChipSummary(chip)
        defer {
            sensor.closeSession()
        }

        let tmplDatas = loaded.map { $0.data }
        var consecutiveIoRecoveries = 0
        while !isCancelled() {
            let liveConsole = peerValidator.currentConsoleState()
            if liveConsole.consoleUid != ctx.uid || !liveConsole.isScreenLocked {
                if !liveConsole.isScreenLocked {
                    noteScreenUnlocked(uid: ctx.uid)
                }
                logUnlock("session unlocked; disarming")
                _ = emit(XFEvent(kind: "error", code: "not_locked", message: "Session unlocked"))
                return emitted
            }

            switch sensor.waitAndCapture(timeoutMs: 3000) {
            case .timeout:
                continue
            case .cancelled:
                logUnlock("cancelled")
                return emitted
            case .sessionLost:
                // S0ix sleep occurred: do NOT count as a finger miss!
                logUnlock("session lost across sleep")
                _ = emit(XFEvent(kind: "error", code: "session_lost", message: "Sensor session reset across sleep"))
                return emitted
            case .ioError(let msg):
                if !isCancelled() && consecutiveIoRecoveries < 2 {
                    consecutiveIoRecoveries += 1
                    logUnlock("ioError (\(msg)); recovery reopen #\(consecutiveIoRecoveries)")
                    if case .success(let reopened) = sensor.openSession(), reopened == chip {
                        continue
                    }
                }
                logUnlock("unrecoverable ioError: \(msg)")
                _ = emit(XFEvent(kind: "error", code: "sensor_io", message: msg))
                return emitted
            case .captured(var pixels):
                consecutiveIoRecoveries = 0
                defer {
                    pixels.resetBytes(in: 0..<pixels.count)
                }
                let (idResult, burstFrames, statsStr) = matchTouchBurst(
                    initialPixels: pixels,
                    chip: chip,
                    templates: tmplDatas,
                    isCancelled: isCancelled
                )
                switch idResult {
                case .lowQuality:
                    logUnlock("low_quality touch (frames=\(burstFrames) \(statsStr))")
                    if !emit(XFEvent(kind: "retry", code: "low_quality", message: "Touch lightly on the center of the power button")) {
                        return emitted
                    }
                    _ = sensor.waitFingerUp(timeoutMs: 2000)

                case .noMatch:
                    let misses = recordMiss(for: ctx.uid)
                    logUnlock("no_match (\(misses)/\(XFingerConstants.maxMissesPerLock), frames=\(burstFrames) \(statsStr))")
                    if misses >= XFingerConstants.maxMissesPerLock {
                        _ = emit(XFEvent(kind: "error", backedOff: true, code: "backed_off", message: "5 unrecognized attempts; password required"))
                        return emitted
                    }
                    if !emit(XFEvent(kind: "retry", code: "no_match", message: "Fingerprint not recognized (\(misses)/\(XFingerConstants.maxMissesPerLock))")) {
                        return emitted
                    }
                    _ = sensor.waitFingerUp(timeoutMs: 2000)

                case .error(let errStr):
                    logUnlock("match_error: \(errStr)")
                    _ = emit(XFEvent(kind: "error", code: "match_error", message: errStr))
                    return emitted

                case .matched(let idx, let inliers, let learnedTemplate):
                    // Re-verify ALL 4 gates right before releasing password!
                    let finalConsole = peerValidator.currentConsoleState()
                    guard finalConsole.consoleUid == ctx.uid,
                          let username = finalConsole.username,
                          finalConsole.isScreenLocked else {
                        logUnlock("matched, but screen no longer locked")
                        _ = emit(XFEvent(kind: "error", code: "not_locked", message: "Screen no longer locked"))
                        return emitted
                    }
                    guard !isBackedOff(for: ctx.uid) else {
                        _ = emit(XFEvent(kind: "error", backedOff: true, code: "backed_off"))
                        return emitted
                    }

                    let rec = loaded[idx].record
                    if let enriched = learnedTemplate {
                        _ = try? templateStore.saveFinger(uid: ctx.uid, fingerId: rec.id, label: rec.label, templateData: enriched)
                        logUnlock("adaptive gallery enriched finger=\(rec.id) (\(enriched.count) bytes)")
                    }
                    switch secretStore.loadValidatedUnlockPassword(username: username) {
                    case .failure(.notConfigured):
                        logUnlock("matched finger=\(rec.id) inliers=\(inliers), but password_not_set")
                        _ = emit(XFEvent(kind: "error", code: "password_not_set", message: "Unlock password not configured in XFinger"))
                    case .failure(.passwordOutdated):
                        logUnlock("matched finger=\(rec.id) inliers=\(inliers), but password_outdated")
                        _ = emit(XFEvent(kind: "error", code: "password_outdated", message: "macOS login password changed; update password in XFinger"))
                    case .failure(let err):
                        logUnlock("matched finger=\(rec.id) inliers=\(inliers), but keychain_error (\(err))")
                        _ = emit(XFEvent(kind: "error", code: "keychain_error", message: "Failed to read System keychain"))
                    case .success(let verifiedPassword):
                        logUnlock("matched finger=\(rec.id) frame=\(burstFrames) \(statsStr) -> releasing unlock_secret")
                        noteScreenUnlocked(uid: ctx.uid)
                        _ = emit(XFEvent(
                            kind: "unlock_secret",
                            fingerId: rec.id,
                            label: rec.label,
                            password: verifiedPassword
                        ))
                    }
                    return emitted
                }
            }
        }
        return emitted
    }

    private func logEnroll(_ message: String) {
        if let data = "[xfingerd] enroll: \(message)\n".data(using: .utf8) {
            FileHandle.standardError.write(data)
        }
    }

    public func runEnrollSession(
        request: XFRequest,
        peer: PeerInfo,
        isCancelled: () -> Bool,
        onEvent: (XFEvent) -> Bool
    ) {
        let auth = authorizeConsolePeer(peer)
        guard case .success(let ctx) = auth else {
            if case .failure(let errEvt) = auth { _ = onEvent(errEvt) }
            return
        }

        let existingFingers = (try? templateStore.listFingers(uid: ctx.uid)) ?? []
        if existingFingers.count >= XFingerConstants.maxFingersPerLockOrUser {
            _ = onEvent(XFEvent(kind: "error", code: "max_fingers", message: "Maximum of 5 fingers already enrolled"))
            return
        }

        guard let pw = request.password, secretStore.verifySystemPassword(username: ctx.username, password: pw) else {
            _ = onEvent(XFEvent(kind: "error", code: "invalid_password", message: "Enter your macOS login password to enroll a new finger"))
            return
        }

        let tOpen0 = DispatchTime.now().uptimeNanoseconds
        guard case .success(let chip) = sensor.openSession() else {
            _ = onEvent(XFEvent(kind: "error", code: "sensor_unavailable", message: "指纹传感器不可用"))
            return
        }
        let openMs = Double(DispatchTime.now().uptimeNanoseconds - tOpen0) / 1_000_000.0
        logEnroll("opened \(chip.displayName) in \(String(format: "%.1f", openMs)) ms")
        setCachedChipSummary(chip)
        defer { sensor.closeSession() }

        guard let handle = sensor.beginEnrollment(chip: chip) else {
            _ = onEvent(XFEvent(kind: "error", code: "enroll_init_failed", message: "不支持的传感器型号"))
            return
        }

        let total = XFingerConstants.enrollStages
        let centerCount = total / 2
        var completed = 0
        var consecutiveIoRecoveries = 0
        _ = onEvent(XFEvent(
            kind: "enroll_progress",
            stage: 0,
            totalStages: total,
            message: "请按平时解锁的握持姿势，自然轻触电源键（第 1/\(total) 次）"
        ))

        while completed < total && !isCancelled() {
            let tCap0 = DispatchTime.now().uptimeNanoseconds
            switch sensor.waitAndCapture(timeoutMs: 15000) {
            case .timeout:
                logEnroll("waitAndCapture timed out at stage \(completed)/\(total)")
                if !onEvent(XFEvent(
                    kind: "retry",
                    stage: completed,
                    totalStages: total,
                    code: "timeout",
                    message: "等待触碰超时，请继续轻触电源键（第 \(completed + 1)/\(total) 次）"
                )) {
                    return
                }
            case .cancelled:
                logEnroll("cancelled at stage \(completed)/\(total)")
                return
            case .sessionLost:
                logEnroll("session lost due to sleep at stage \(completed)/\(total)")
                _ = onEvent(XFEvent(kind: "error", code: "session_lost", message: "系统休眠导致录入中断，请重新开始"))
                return
            case .ioError(let msg):
                if !isCancelled() && consecutiveIoRecoveries < 3 {
                    consecutiveIoRecoveries += 1
                    logEnroll("ioError at stage \(completed)/\(total) (\(msg)); recovery reopen #\(consecutiveIoRecoveries)")
                    if case .success(let reopened) = sensor.openSession(), reopened == chip {
                        if !onEvent(XFEvent(
                            kind: "retry",
                            stage: completed,
                            totalStages: total,
                            code: "sensor_recovered",
                            message: "传感器已自动恢复，请抬起手指后再次轻触电源键（第 \(completed + 1)/\(total) 次）"
                        )) {
                            return
                        }
                        continue
                    }
                }
                logEnroll("unrecoverable ioError at stage \(completed)/\(total): \(msg)")
                _ = onEvent(XFEvent(kind: "error", code: "sensor_io", message: msg))
                return
            case .captured(var pixels):
                consecutiveIoRecoveries = 0
                let capMs = Double(DispatchTime.now().uptimeNanoseconds - tCap0) / 1_000_000.0
                defer { pixels.resetBytes(in: 0..<pixels.count) }
                var stepOutcome = handle.addSample(pixels: pixels)
                if case .retry(let r0, _) = stepOutcome, r0 == "low_quality", !isCancelled(),
                   case .captured(var settledPixels) = sensor.recaptureInContact(settleMs: 45) {
                    defer { settledPixels.resetBytes(in: 0..<settledPixels.count) }
                    stepOutcome = handle.addSample(pixels: settledPixels)
                }
                switch stepOutcome {
                case .accepted(let count):
                    completed = count
                    if completed >= total {
                        logEnroll("accepted final stage \(completed)/\(total) (wait+cap=\(String(format: "%.1f", capMs)) ms)")
                        if !onEvent(XFEvent(
                            kind: "enroll_progress",
                            stage: completed,
                            totalStages: total,
                            message: "第 \(completed)/\(total) 次采集成功，正在保存指纹模板…"
                        )) {
                            return
                        }
                    } else {
                        if !onEvent(XFEvent(
                            kind: "enroll_progress",
                            stage: completed,
                            totalStages: total,
                            message: "第 \(completed)/\(total) 次采集成功 — 请抬起手指"
                        )) {
                            return
                        }
                        let tUp0 = DispatchTime.now().uptimeNanoseconds
                        let lifted = sensor.waitFingerUp(timeoutMs: 4000)
                        let upMs = Double(DispatchTime.now().uptimeNanoseconds - tUp0) / 1_000_000.0
                        logEnroll("accepted stage \(completed)/\(total) (wait+cap=\(String(format: "%.1f", capMs)) ms, lift=\(String(format: "%.1f", upMs)) ms, ok=\(lifted))")
                        if isCancelled() { return }
                        let stagePrompt: String
                        if completed < centerCount {
                            stagePrompt = "请贴近常用中心向旁微移约 1 毫米，轻触电源键（第 \(completed + 1)/\(total) 次）"
                        } else if completed == centerCount {
                            stagePrompt = "中心区域已拼合！接下来请微移 1~2 毫米录入周边边缘（第 \(completed + 1)/\(total) 次）"
                        } else {
                            stagePrompt = "请换一个相邻边缘角度（微移 1~2 毫米），轻触电源键（第 \(completed + 1)/\(total) 次）"
                        }
                        if !onEvent(XFEvent(
                            kind: "enroll_progress",
                            stage: completed,
                            totalStages: total,
                            message: stagePrompt
                        )) {
                            return
                        }
                    }
                case .retry(let reason, let count):
                    completed = count
                    let liftNotice: String
                    let nextPrompt: String
                    switch reason {
                    case "duplicate":
                        liftNotice = "与已录位置太重合 — 请先抬起手指"
                        nextPrompt = "请向周围微移 1~2 毫米（不要按完全同一位置），轻触电源键（第 \(completed + 1)/\(total) 次）"
                    case "too_far":
                        liftNotice = "移动跨度偏大 — 请先抬起手指"
                        nextPrompt = "请贴近刚才的位置微移 1~2 毫米，轻触电源键（第 \(completed + 1)/\(total) 次）"
                    default:
                        liftNotice = "接触面积偏小 — 请先抬起手指"
                        nextPrompt = "请让指腹完整贴合电源键表面，再次轻触电源键（第 \(completed + 1)/\(total) 次）"
                    }
                    if !onEvent(XFEvent(kind: "retry", stage: completed, totalStages: total, code: reason, message: liftNotice)) {
                        return
                    }
                    let tUp0 = DispatchTime.now().uptimeNanoseconds
                    let lifted = sensor.waitFingerUp(timeoutMs: 4000)
                    let upMs = Double(DispatchTime.now().uptimeNanoseconds - tUp0) / 1_000_000.0
                    logEnroll("retry(\(reason)) at stage \(completed)/\(total) (wait+cap=\(String(format: "%.1f", capMs)) ms, lift=\(String(format: "%.1f", upMs)) ms, ok=\(lifted))")
                    if isCancelled() { return }
                    if !onEvent(XFEvent(kind: "enroll_progress", stage: completed, totalStages: total, message: nextPrompt)) {
                        return
                    }
                case .failed(let msg):
                    logEnroll("addSample failed: \(msg)")
                    _ = onEvent(XFEvent(kind: "error", code: "enroll_failed", message: msg))
                    return
                }
            }
        }

        guard completed == XFingerConstants.enrollStages else { return }
        switch handle.finish() {
        case .failure:
            _ = onEvent(XFEvent(kind: "error", code: "enroll_finish_failed", message: "Failed to finalize fingerprint template"))
        case .success(let tmplData):
            let fid = request.fingerId ?? "finger-\(Int(Date().timeIntervalSince1970))"
            let label = request.label ?? "手指 \(existingFingers.count + 1)"
            do {
                let rec = try templateStore.saveFinger(uid: ctx.uid, fingerId: fid, label: label, templateData: tmplData)
                let all = try? templateStore.listFingers(uid: ctx.uid)
                _ = onEvent(XFEvent(kind: "ok", fingerId: rec.id, label: rec.label, fingers: all, message: "Enrollment complete"))
            } catch TemplateStoreError.maxFingersReached {
                _ = onEvent(XFEvent(kind: "error", code: "max_fingers", message: "Maximum of 5 fingers reached"))
            } catch {
                _ = onEvent(XFEvent(kind: "error", code: "store_error", message: "Failed to save template"))
            }
        }
    }

    public func runVerifyTestSession(
        peer: PeerInfo,
        isCancelled: () -> Bool,
        onEvent: (XFEvent) -> Bool
    ) {
        let auth = authorizeConsolePeer(peer)
        guard case .success(let ctx) = auth else {
            if case .failure(let errEvt) = auth { _ = onEvent(errEvt) }
            return
        }
        guard let loaded = try? templateStore.loadTemplates(uid: ctx.uid), !loaded.isEmpty else {
            _ = onEvent(XFEvent(kind: "error", code: "no_templates", message: "请先录入至少一枚指纹"))
            return
        }
        guard case .success(let chip) = sensor.openSession() else {
            _ = onEvent(XFEvent(kind: "error", code: "sensor_unavailable", message: "指纹传感器不可用"))
            return
        }
        setCachedChipSummary(chip)
        defer { sensor.closeSession() }

        var datas = loaded.map { $0.data }
        while !isCancelled() {
            switch sensor.waitAndCapture(timeoutMs: 15000) {
            case .timeout:
                _ = onEvent(XFEvent(kind: "error", code: "timeout", message: "15 秒内未检测到触碰，测试已结束"))
                return
            case .cancelled, .sessionLost:
                return
            case .ioError(let msg):
                _ = onEvent(XFEvent(kind: "error", code: "sensor_io", message: msg))
                return
            case .captured(var pixels):
                defer { pixels.resetBytes(in: 0..<pixels.count) }
                let (verifyRes, burstFrames, statsStr) = matchTouchBurst(
                    initialPixels: pixels,
                    chip: chip,
                    templates: datas,
                    isCancelled: isCancelled
                )
                switch verifyRes {
                case .matched(let idx, let inliers, let learnedTemplate):
                    let rec = loaded[idx].record
                    var learnNote = ""
                    if let enriched = learnedTemplate {
                        datas[idx] = enriched
                        _ = try? templateStore.saveFinger(uid: ctx.uid, fingerId: rec.id, label: rec.label, templateData: enriched)
                        learnNote = "，已自动学习新角度"
                    }
                    logUnlock("verify_test matched finger=\(rec.id) frame=\(burstFrames) \(statsStr)\(learnNote.isEmpty ? "" : " [learned]")")
                    if !onEvent(XFEvent(
                        kind: "matched",
                        fingerId: rec.id,
                        label: rec.label,
                        message: "✓ 识别成功：\(rec.label)（匹配点 \(inliers)\(learnNote)）— 可继续连续轻触测试，或点「取消当前操作」结束"
                    )) {
                        return
                    }
                    _ = sensor.waitFingerUp(timeoutMs: 3000)
                case .noMatch:
                    logUnlock("verify_test no_match frames=\(burstFrames) \(statsStr)")
                    if !onEvent(XFEvent(
                        kind: "retry",
                        code: "no_match",
                        message: "未命中已录区域 — 可靠近中心微调角度继续轻触测试（自动扩展学习）"
                    )) {
                        return
                    }
                    _ = sensor.waitFingerUp(timeoutMs: 3000)
                case .lowQuality:
                    logUnlock("verify_test low_quality frames=\(burstFrames) \(statsStr)")
                    if !onEvent(XFEvent(kind: "retry", code: "low_quality", message: "接触面积偏小 — 请让指腹贴合电源键再次轻触测试")) {
                        return
                    }
                    _ = sensor.waitFingerUp(timeoutMs: 2500)
                case .error(let msg):
                    _ = onEvent(XFEvent(kind: "error", code: "match_error", message: msg))
                    return
                }
            }
        }
    }
}

private extension XFingerConstants {
    static var maxFingersPerLockOrUser: Int { maxFingersPerUser }
}

public final class DaemonSocketServer {
    private let socketPath: String
    private let engine: DaemonEngine
    private let peerValidator: PeerValidating
    private let sensor: SensorOperating
    private let sensorQueue = DispatchQueue(label: "io.xstation.xfingerd.sensor")
    private let clientQueue = DispatchQueue(label: "io.xstation.xfingerd.clients", attributes: .concurrent)
    private let watchQueue = DispatchQueue(label: "io.xstation.xfingerd.watch", attributes: .concurrent)
    private let acceptQueue = DispatchQueue(label: "io.xstation.xfingerd.accept")
    private let sessionLock = NSLock()
    private var activeSessionToken: SensorCancelToken?
    private var listenFd: Int32 = -1
    private var stopping = false

    public convenience init(
        socketPath: String = XFingerConstants.socketPath,
        templateStore: TemplateStore = TemplateStore(),
        secretStore: SecretStore = SecretStore(),
        peerValidator: PeerValidating = SystemPeerValidator(),
        sensorBackend: LibFte3600SensorBackend = LibFte3600SensorBackend()
    ) {
        self.init(
            socketPath: socketPath,
            templateStore: templateStore,
            secretStore: secretStore,
            peerValidator: peerValidator,
            customSensor: sensorBackend
        )
    }

    public init(
        socketPath: String = XFingerConstants.socketPath,
        templateStore: TemplateStore = TemplateStore(),
        secretStore: SecretStore = SecretStore(),
        peerValidator: PeerValidating = SystemPeerValidator(),
        customSensor: SensorOperating
    ) {
        self.socketPath = socketPath
        self.peerValidator = peerValidator
        self.sensor = customSensor
        self.engine = DaemonEngine(
            templateStore: templateStore,
            secretStore: secretStore,
            peerValidator: peerValidator,
            sensor: customSensor
        )
    }

    private func bindAndListen() throws {
        unlink(socketPath)
        listenFd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listenFd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8CString)
        guard pathBytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            close(listenFd)
            listenFd = -1
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENAMETOOLONG))
        }
        withUnsafeMutablePointer(to: &addr.sun_path) { sunPtr in
            let raw = UnsafeMutableRawPointer(sunPtr).assumingMemoryBound(to: CChar.self)
            for (i, b) in pathBytes.enumerated() {
                raw[i] = b
            }
        }

        let bindRc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                bind(listenFd, saPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRc == 0 else {
            let err = errno
            close(listenFd)
            listenFd = -1
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }
        _ = chmod(socketPath, 0o666)
        guard listen(listenFd, 8) == 0 else {
            let err = errno
            close(listenFd)
            listenFd = -1
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }
        signal(SIGPIPE, SIG_IGN)
    }

    private func acceptLoop() {
        while true {
            sessionLock.lock()
            let fd = listenFd
            let isStopping = stopping
            sessionLock.unlock()
            if isStopping || fd < 0 {
                break
            }
            let clientFd = accept(fd, nil, nil)
            if clientFd < 0 {
                if errno == EINTR { continue }
                sessionLock.lock()
                let stopNow = stopping
                sessionLock.unlock()
                if stopNow { break }
                usleep(50_000)
                continue
            }
            var one: Int32 = 1
            _ = setsockopt(clientFd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            clientQueue.async { [weak self] in
                self?.handleClient(fd: clientFd)
            }
        }
    }

    public func startListening() throws {
        sessionLock.lock()
        stopping = false
        sessionLock.unlock()
        try bindAndListen()
        acceptQueue.async { [weak self] in
            self?.acceptLoop()
        }
    }

    public func stopListening() {
        sessionLock.lock()
        stopping = true
        let tok = activeSessionToken
        let fd = listenFd
        listenFd = -1
        sessionLock.unlock()
        tok?.cancel()
        if fd >= 0 {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
        unlink(socketPath)
    }

    public func runForever() -> Never {
        do {
            try bindAndListen()
        } catch {
            FileHandle.standardError.write("xfingerd: bind/listen(\(socketPath)) failed: \(error)\n".data(using: .utf8)!)
            exit(1)
        }
        acceptLoop()
        exit(0)
    }

    private func sendEvent(_ evt: XFEvent, to fd: Int32) -> Bool {
        guard var data = try? JSONEncoder().encode(evt) else { return false }
        data.append(0x0A)
        defer {
            if evt.password != nil {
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

    private func readLine(from fd: Int32) -> Data? {
        var line = Data()
        var byte: UInt8 = 0
        while line.count < 8192 {
            let n = Darwin.recv(fd, &byte, 1, 0)
            if n == 0 { return line.isEmpty ? nil : line }
            if n < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if byte == 0x0A {
                return line
            }
            line.append(byte)
        }
        return nil
    }

    private func handleClient(fd: Int32) {
        defer { close(fd) }
        guard let peer = peerValidator.validatePeer(fd: fd) else {
            _ = sendEvent(XFEvent(kind: "error", code: "unauthorized_peer", message: "Peer validation failed"), to: fd)
            return
        }
        guard var reqData = readLine(from: fd) else { return }
        defer { reqData.resetBytes(in: 0..<reqData.count) }

        guard let req = try? JSONDecoder().decode(XFRequest.self, from: reqData) else {
            _ = sendEvent(XFEvent(kind: "error", code: "bad_request", message: "Invalid JSON request"), to: fd)
            return
        }

        if req.op == "cancel" {
            if let errEvt = engine.checkAuthorizedConsolePeer(peer) {
                _ = sendEvent(errEvt, to: fd)
                return
            }
            sessionLock.lock()
            let tok = activeSessionToken
            sessionLock.unlock()
            tok?.cancel()
            _ = sendEvent(XFEvent(kind: "ok"), to: fd)
            return
        }

        if req.op == "unlock_arm" || req.op == "enroll_start" || req.op == "verify_test" {
            if let errEvt = engine.checkAuthorizedConsolePeer(peer) {
                _ = sendEvent(errEvt, to: fd)
                return
            }

            let sessionToken = SensorCancelToken()
            sessionLock.lock()
            let previousToken = activeSessionToken
            activeSessionToken = sessionToken
            sessionLock.unlock()
            previousToken?.cancel()

            let watchDone = DispatchSemaphore(value: 0)
            let watchSource = DispatchSource.makeReadSource(fileDescriptor: fd, queue: watchQueue)
            watchSource.setEventHandler {
                var buf = [UInt8](repeating: 0, count: 64)
                let n = Darwin.recv(fd, &buf, buf.count, MSG_DONTWAIT)
                if n == 0 || (n > 0 && String(bytes: buf.prefix(n), encoding: .utf8)?.contains("cancel") == true) {
                    sessionToken.cancel()
                }
            }
            watchSource.setCancelHandler {
                watchDone.signal()
            }
            watchSource.resume()
            defer {
                sessionLock.lock()
                if activeSessionToken === sessionToken {
                    activeSessionToken = nil
                }
                sessionLock.unlock()
                watchSource.cancel()
                watchDone.wait()
            }

            sensorQueue.sync {
                self.sensor.setCancelToken(sessionToken)
                let checkCancel = { sessionToken.isCancelled }
                switch req.op {
                case "unlock_arm":
                    _ = self.engine.runUnlockArmSession(peer: peer, isCancelled: checkCancel) { evt in
                        self.sendEvent(evt, to: fd)
                    }
                case "enroll_start":
                    self.engine.runEnrollSession(request: req, peer: peer, isCancelled: checkCancel) { evt in
                        self.sendEvent(evt, to: fd)
                    }
                case "verify_test":
                    self.engine.runVerifyTestSession(peer: peer, isCancelled: checkCancel) { evt in
                        self.sendEvent(evt, to: fd)
                    }
                default:
                    break
                }
            }
            return
        }

        if req.op == "status" && !engine.hasCachedChip {
            sessionLock.lock()
            let busy = (activeSessionToken != nil)
            sessionLock.unlock()
            if !busy {
                sensorQueue.sync {
                    self.engine.probeSensorChipIfNeeded()
                }
            }
        }
        let reply = engine.handleSimpleRequest(req, peer: peer, probeSensorIfIdle: false)
        _ = sendEvent(reply, to: fd)
    }
}
