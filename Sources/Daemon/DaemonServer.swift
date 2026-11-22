// SPDX-License-Identifier: BSD-3-Clause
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
    case matched(index: Int, inliers: UInt32)
    case noMatch
    case lowQuality
    case error(String)
}

public enum SensorEnrollStepResult: Equatable {
    case accepted(completed: Int)
    case retry(reason: String, completed: Int)
    case failed(String)
}

public protocol SensorEnrollHandle: AnyObject {
    func addSample(pixels: Data) -> SensorEnrollStepResult
    func finish() -> Result<Data, SensorBackendError>
}

public protocol SensorOperating: AnyObject {
    func openSession() -> Result<SensorChipSummary, SensorBackendError>
    func waitAndCapture(timeoutMs: UInt32) -> SensorCaptureResult
    func waitFingerUp(timeoutMs: UInt32) -> Bool
    func identify(pixels: Data, chip: SensorChipSummary, templates: [Data]) -> SensorIdentifyResult
    func beginEnrollment(chip: SensorChipSummary) -> SensorEnrollHandle?
    func closeSession()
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
        guard xf_core_enroll_begin(&info, &out) == XF_OK.rawValue, let valid = out else {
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
        return .failed(String(cString: xf_core_error_string(rc)))
    }

    func finish() -> Result<Data, SensorBackendError> {
        guard let p = ptr else { return .failure(.internalError) }
        var buf = Data(count: 60000)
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
    public var cancelFlag: Int32 = 0

    public init(firmwareDir: String = XFingerConstants.firmwareDir) {
        self.firmwareDir = firmwareDir
    }

    public func openSession() -> Result<SensorChipSummary, SensorBackendError> {
        closeSession()
        cancelFlag = 0
        var out: OpaquePointer?
        let rc = firmwareDir.withCString { cFwDir in
            withUnsafeMutablePointer(to: &cancelFlag) { cancelPtr in
                xf_core_open_iokit(cFwDir, cancelPtr, &out)
            }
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

    public func waitFingerUp(timeoutMs: UInt32) -> Bool {
        guard let s = session else { return false }
        return xf_core_wait_finger_up(s, timeoutMs) == XF_OK.rawValue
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
        var inliers: UInt32 = 0

        let nsDatas = templates.map { $0 as NSData }
        var ptrs: [UnsafePointer<UInt8>?] = nsDatas.map { $0.bytes.assumingMemoryBound(to: UInt8.self) }
        var lens: [Int] = nsDatas.map { $0.length }

        let rc = pixels.withUnsafeBytes { rawPix -> Int32 in
            guard let pixBase = rawPix.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return XF_ERR_ARGS.rawValue
            }
            return ptrs.withUnsafeMutableBufferPointer { ptrBuf in
                lens.withUnsafeMutableBufferPointer { lenBuf in
                    xf_core_identify(
                        &info,
                        pixBase,
                        rawPix.count,
                        ptrBuf.baseAddress,
                        lenBuf.baseAddress,
                        templates.count,
                        &matchedIdx,
                        &inliers
                    )
                }
            }
        }
        switch rc {
        case XF_OK.rawValue where matchedIdx >= 0:
            return .matched(index: Int(matchedIdx), inliers: inliers)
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

    private let stateLock = NSLock()
    private var missesByUid: [uid_t: Int] = [:]
    private var lastKnownChip: SensorChipSummary?

    public init(
        templateStore: TemplateStore,
        secretStore: SecretStore,
        peerValidator: PeerValidating,
        sensor: SensorOperating
    ) {
        self.templateStore = templateStore
        self.secretStore = secretStore
        self.peerValidator = peerValidator
        self.sensor = sensor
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

    public func handleSimpleRequest(_ req: XFRequest, peer: PeerInfo) -> XFEvent {
        let auth = authorizeConsolePeer(peer)
        guard case .success(let ctx) = auth else {
            if case .failure(let errEvt) = auth { return errEvt }
            return XFEvent(kind: "error", code: "unauthorized_peer")
        }

        switch req.op {
        case "status":
            let fingers = (try? templateStore.listFingers(uid: ctx.uid)) ?? []
            let hasPw = secretStore.hasStoredPassword(username: ctx.username)
            if lastKnownChip == nil {
                if case .success(let chip) = sensor.openSession() {
                    lastKnownChip = chip
                    sensor.closeSession()
                }
            }
            return XFEvent(
                kind: "status",
                fingers: fingers,
                sensorPresent: lastKnownChip != nil,
                chipName: lastKnownChip?.displayName,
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
        let auth = authorizeConsolePeer(peer)
        guard case .success(let ctx) = auth else {
            if case .failure(let errEvt) = auth { _ = emit(errEvt) }
            return emitted
        }

        // Gate 2 (initial check): Screen must be locked
        guard ctx.isLocked else {
            _ = emit(XFEvent(kind: "error", code: "not_locked", message: "Screen is not locked"))
            return emitted
        }

        // Gate 4: Backoff check (< 5 misses in current lock cycle)
        if isBackedOff(for: ctx.uid) {
            _ = emit(XFEvent(kind: "error", backedOff: true, code: "backed_off", message: "Too many unrecognized touches; enter password"))
            return emitted
        }

        guard let loaded = try? templateStore.loadTemplates(uid: ctx.uid), !loaded.isEmpty else {
            _ = emit(XFEvent(kind: "error", code: "no_templates", message: "No enrolled fingerprints"))
            return emitted
        }

        guard case .success(let chip) = sensor.openSession() else {
            _ = emit(XFEvent(kind: "error", code: "sensor_unavailable", message: "Fingerprint sensor unavailable"))
            return emitted
        }
        lastKnownChip = chip
        defer {
            sensor.closeSession()
        }

        let tmplDatas = loaded.map { $0.data }
        while !isCancelled() {
            let liveConsole = peerValidator.currentConsoleState()
            if liveConsole.consoleUid != ctx.uid || !liveConsole.isScreenLocked {
                if !liveConsole.isScreenLocked {
                    noteScreenUnlocked(uid: ctx.uid)
                }
                _ = emit(XFEvent(kind: "error", code: "not_locked", message: "Session unlocked"))
                return emitted
            }

            switch sensor.waitAndCapture(timeoutMs: 3000) {
            case .timeout:
                continue
            case .cancelled:
                return emitted
            case .sessionLost:
                // S0ix sleep occurred: do NOT count as a finger miss!
                _ = emit(XFEvent(kind: "error", code: "session_lost", message: "Sensor session reset across sleep"))
                return emitted
            case .ioError(let msg):
                _ = emit(XFEvent(kind: "error", code: "sensor_io", message: msg))
                return emitted
            case .captured(var pixels):
                defer {
                    pixels.resetBytes(in: 0..<pixels.count)
                }
                let idResult = sensor.identify(pixels: pixels, chip: chip, templates: tmplDatas)
                switch idResult {
                case .lowQuality:
                    if !emit(XFEvent(kind: "retry", code: "low_quality", message: "Touch lightly on the center of the power button")) {
                        return emitted
                    }
                    _ = sensor.waitFingerUp(timeoutMs: 2000)

                case .noMatch:
                    let misses = recordMiss(for: ctx.uid)
                    if misses >= XFingerConstants.maxMissesPerLock {
                        _ = emit(XFEvent(kind: "error", backedOff: true, code: "backed_off", message: "5 unrecognized attempts; password required"))
                        return emitted
                    }
                    if !emit(XFEvent(kind: "retry", code: "no_match", message: "Fingerprint not recognized (\(misses)/\(XFingerConstants.maxMissesPerLock))")) {
                        return emitted
                    }
                    _ = sensor.waitFingerUp(timeoutMs: 2000)

                case .error(let errStr):
                    _ = emit(XFEvent(kind: "error", code: "match_error", message: errStr))
                    return emitted

                case .matched(let idx, _):
                    // Re-verify ALL 4 gates right before releasing password!
                    let finalConsole = peerValidator.currentConsoleState()
                    guard finalConsole.consoleUid == ctx.uid,
                          let username = finalConsole.username,
                          finalConsole.isScreenLocked else {
                        _ = emit(XFEvent(kind: "error", code: "not_locked", message: "Screen no longer locked"))
                        return emitted
                    }
                    guard !isBackedOff(for: ctx.uid) else {
                        _ = emit(XFEvent(kind: "error", backedOff: true, code: "backed_off"))
                        return emitted
                    }

                    let rec = loaded[idx].record
                    switch secretStore.loadValidatedUnlockPassword(username: username) {
                    case .failure(.notConfigured):
                        _ = emit(XFEvent(kind: "error", code: "password_not_set", message: "Unlock password not configured in XFinger"))
                    case .failure(.passwordOutdated):
                        _ = emit(XFEvent(kind: "error", code: "password_outdated", message: "macOS login password changed; update password in XFinger"))
                    case .failure:
                        _ = emit(XFEvent(kind: "error", code: "keychain_error", message: "Failed to read System keychain"))
                    case .success(let verifiedPassword):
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

        guard case .success(let chip) = sensor.openSession() else {
            _ = onEvent(XFEvent(kind: "error", code: "sensor_unavailable", message: "Fingerprint sensor unavailable"))
            return
        }
        lastKnownChip = chip
        defer { sensor.closeSession() }

        guard let handle = sensor.beginEnrollment(chip: chip) else {
            _ = onEvent(XFEvent(kind: "error", code: "enroll_init_failed", message: "Unsupported sensor profile"))
            return
        }

        var completed = 0
        _ = onEvent(XFEvent(kind: "enroll_progress", stage: 0, totalStages: XFingerConstants.enrollStages, message: "Rest your finger on the power button"))

        while completed < XFingerConstants.enrollStages && !isCancelled() {
            switch sensor.waitAndCapture(timeoutMs: 15000) {
            case .timeout:
                if !onEvent(XFEvent(kind: "retry", stage: completed, totalStages: XFingerConstants.enrollStages, code: "timeout", message: "Timed out waiting for touch; try again")) {
                    return
                }
            case .cancelled:
                return
            case .sessionLost:
                _ = onEvent(XFEvent(kind: "error", code: "session_lost", message: "Enrollment interrupted by sleep"))
                return
            case .ioError(let msg):
                _ = onEvent(XFEvent(kind: "error", code: "sensor_io", message: msg))
                return
            case .captured(var pixels):
                defer { pixels.resetBytes(in: 0..<pixels.count) }
                switch handle.addSample(pixels: pixels) {
                case .accepted(let count):
                    completed = count
                    if !onEvent(XFEvent(kind: "enroll_progress", stage: completed, totalStages: XFingerConstants.enrollStages, message: "Sample \(completed)/\(XFingerConstants.enrollStages) captured — lift finger")) {
                        return
                    }
                    _ = sensor.waitFingerUp(timeoutMs: 4000)
                case .retry(let reason, let count):
                    completed = count
                    let hint = (reason == "duplicate")
                        ? "Shift your finger angle slightly before touching again"
                        : "Press slightly firmer across the sensor surface"
                    if !onEvent(XFEvent(kind: "retry", stage: completed, totalStages: XFingerConstants.enrollStages, code: reason, message: hint)) {
                        return
                    }
                    _ = sensor.waitFingerUp(timeoutMs: 4000)
                case .failed(let msg):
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
            _ = onEvent(XFEvent(kind: "error", code: "no_templates", message: "Enroll at least one finger first"))
            return
        }
        guard case .success(let chip) = sensor.openSession() else {
            _ = onEvent(XFEvent(kind: "error", code: "sensor_unavailable", message: "Fingerprint sensor unavailable"))
            return
        }
        lastKnownChip = chip
        defer { sensor.closeSession() }

        let datas = loaded.map { $0.data }
        while !isCancelled() {
            switch sensor.waitAndCapture(timeoutMs: 10000) {
            case .timeout:
                _ = onEvent(XFEvent(kind: "error", code: "timeout", message: "No touch detected"))
                return
            case .cancelled, .sessionLost:
                return
            case .ioError(let msg):
                _ = onEvent(XFEvent(kind: "error", code: "sensor_io", message: msg))
                return
            case .captured(var pixels):
                defer { pixels.resetBytes(in: 0..<pixels.count) }
                switch sensor.identify(pixels: pixels, chip: chip, templates: datas) {
                case .matched(let idx, _):
                    let rec = loaded[idx].record
                    _ = onEvent(XFEvent(kind: "matched", fingerId: rec.id, label: rec.label, message: "Matched \(rec.label)"))
                    return
                case .noMatch:
                    _ = onEvent(XFEvent(kind: "retry", code: "no_match", message: "Did not match any enrolled finger"))
                    return
                case .lowQuality:
                    if !onEvent(XFEvent(kind: "retry", code: "low_quality", message: "Low quality touch — try again")) {
                        return
                    }
                    _ = sensor.waitFingerUp(timeoutMs: 2000)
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
    private let sensorBackend: LibFte3600SensorBackend
    private let sensorQueue = DispatchQueue(label: "io.xstation.xfingerd.sensor")
    private let clientQueue = DispatchQueue(label: "io.xstation.xfingerd.clients", attributes: .concurrent)
    private var listenFd: Int32 = -1

    public init(
        socketPath: String = XFingerConstants.socketPath,
        templateStore: TemplateStore = TemplateStore(),
        secretStore: SecretStore = SecretStore(),
        peerValidator: PeerValidating = SystemPeerValidator(),
        sensorBackend: LibFte3600SensorBackend = LibFte3600SensorBackend()
    ) {
        self.socketPath = socketPath
        self.peerValidator = peerValidator
        self.sensorBackend = sensorBackend
        self.engine = DaemonEngine(
            templateStore: templateStore,
            secretStore: secretStore,
            peerValidator: peerValidator,
            sensor: sensorBackend
        )
    }

    public func runForever() -> Never {
        unlink(socketPath)
        listenFd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listenFd >= 0 else {
            FileHandle.standardError.write("xfingerd: socket() failed\n".data(using: .utf8)!)
            exit(1)
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8CString)
        guard pathBytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            exit(1)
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
            FileHandle.standardError.write("xfingerd: bind(\(socketPath)) failed\n".data(using: .utf8)!)
            exit(1)
        }
        _ = chmod(socketPath, 0o666)
        guard listen(listenFd, 8) == 0 else {
            exit(1)
        }

        signal(SIGPIPE, SIG_IGN)

        while true {
            let clientFd = accept(listenFd, nil, nil)
            if clientFd < 0 {
                if errno == EINTR { continue }
                usleep(50_000)
                continue
            }
            clientQueue.async { [weak self] in
                self?.handleClient(fd: clientFd)
            }
        }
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
            sensorBackend.cancelFlag = 1
            _ = sendEvent(XFEvent(kind: "ok"), to: fd)
            return
        }

        if req.op == "unlock_arm" || req.op == "enroll_start" || req.op == "verify_test" {
            // Cancel any previous in-flight sensor wait so the new session takes over cleanly
            sensorBackend.cancelFlag = 1

            var clientDisconnected = false
            // Watch for client EOF/cancel while sensorQueue runs
            let watchSource = DispatchSource.makeReadSource(fileDescriptor: fd, queue: clientQueue)
            watchSource.setEventHandler { [weak self] in
                var buf = [UInt8](repeating: 0, count: 64)
                let n = Darwin.recv(fd, &buf, buf.count, MSG_DONTWAIT)
                if n == 0 || (n > 0 && String(bytes: buf.prefix(n), encoding: .utf8)?.contains("cancel") == true) {
                    clientDisconnected = true
                    self?.sensorBackend.cancelFlag = 1
                }
            }
            watchSource.resume()
            defer { watchSource.cancel() }

            sensorQueue.sync {
                self.sensorBackend.cancelFlag = 0
                let checkCancel = { clientDisconnected || self.sensorBackend.cancelFlag != 0 }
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

        sensorQueue.sync {
            let reply = self.engine.handleSimpleRequest(req, peer: peer)
            _ = self.sendEvent(reply, to: fd)
        }
    }
}
