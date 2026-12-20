// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import CoreGraphics
import Foundation

final class RecordingKeyEventSink: KeyEventPosting {
    struct PostedEvent: Equatable {
        let keyCode: CGKeyCode
        let keyDown: Bool
        let flags: CGEventFlags
    }

    var events: [PostedEvent] = []
    var sleepCallsUs: [UInt32] = []

    func postKey(keyCode: CGKeyCode, keyDown: Bool, flags: CGEventFlags) -> Bool {
        events.append(PostedEvent(keyCode: keyCode, keyDown: keyDown, flags: flags))
        return true
    }

    func sleepMicroseconds(_ us: UInt32) {
        sleepCallsUs.append(us)
    }
}

final class MockCoordinatorEnvironment: UnlockCoordinatorEnvironment {
    var trace: [String] = []
    var displayAsleep = false
    var screenLocked = false
    var armRequests = 0
    var cancelRequests = 0
    var scheduledAfter: [(delay: TimeInterval, block: () -> Void)] = []
    var typeResult: Result<Void, InjectorError> = .success(())

    func isScreenCurrentlyLocked() -> Bool {
        return screenLocked
    }

    func isMainDisplayAsleep() -> Bool {
        return displayAsleep
    }

    func emitWillUnlockNotification() {
        trace.append("willUnlock")
    }

    func wakeDisplayAndWait150ms() {
        trace.append("wakeDisplay150ms")
        displayAsleep = false
    }

    func injectPassword(_ password: inout String) -> Result<Void, InjectorError> {
        trace.append("typePassword+Return")
        PasswordInjector.zeroOutString(&password)
        return typeResult
    }

    func startDaemonUnlockArm() {
        armRequests += 1
        trace.append("arm")
    }

    func cancelDaemonUnlockArm() {
        cancelRequests += 1
        trace.append("cancel")
    }

    func scheduleAfter(_ seconds: TimeInterval, _ work: @escaping () -> Void) {
        scheduledAfter.append((seconds, work))
    }
}

@main
struct AppCoreTests {
    static func check(_ cond: @autoclosure () throws -> Bool, _ msg: String, line: Int = #line) rethrows {
        if !(try cond()) {
            FileHandle.standardError.write("FAIL (AppCoreTests:\(line)): \(msg)\n".data(using: .utf8)!)
            exit(1)
        }
    }

    static func testASCIIKeyMapResolvesPrintablePasswordUnderAnyIME() {
        let keyMap = PasswordInjector.buildASCIIKeyMap()
        let sample = "Az09!@#$%^&*()-_=+[]{};:',.<>/?"
        check(!keyMap.isEmpty, "ASCII keymap must not be empty")
        for ch in sample {
            guard let stroke = keyMap[ch] else {
                check(false, "Missing keystroke mapping for character: \(ch)")
                return
            }
            let hasCmd = (stroke.flags.rawValue & CGEventFlags.maskCommand.rawValue) != 0
            check(!hasCmd, "Keystroke for \(ch) must NEVER carry Command modifier")
        }
    }

    static func testInjectorAbortsBeforeTypingOnUnmappableCharacter() {
        let sink = RecordingKeyEventSink()
        let injector = PasswordInjector(sink: sink)
        var badPassword = "Pass🔑word"
        let res = injector.typePassword(&badPassword)
        if case .failure(.unmappableCharacter) = res {
            // expected
        } else {
            check(false, "expected .unmappableCharacter, got \(res)")
        }
        check(sink.events.isEmpty, "must abort before posting ANY key event on unmappable character")
        check(badPassword.isEmpty, "input password buffer must be wiped even on failure")
    }

    static func testInjectorPacesReturnKeyForLockScreenSubmission() {
        let sink = RecordingKeyEventSink()
        let injector = PasswordInjector(sink: sink)
        var pw = "a"
        let res = injector.typePassword(&pw)
        if case .success = res {
            // expected
        } else {
            check(false, "expected .success(()) for single ASCII character, got \(res)")
        }
        check(sink.events.count == 4, "expected 4 key events (char down/up + Return down/up), got \(sink.events.count)")
        check(sink.events[2].keyCode == 36 && sink.events[2].keyDown == true, "3rd event must be Return keyDown")
        check(sink.events[3].keyCode == 36 && sink.events[3].keyDown == false, "4th event must be Return keyUp")
        check(
            sink.sleepCallsUs.count >= 3 && sink.sleepCallsUs.last! >= 6_000,
            "expected Return keyDown->keyUp hold delay >= 6ms for SwiftUI LockScreen, got \(sink.sleepCallsUs)"
        )
    }

    static func testUnlockCoordinatorRetriesEarlyNotLockedDuringLockTransition() {
        let env = MockCoordinatorEnvironment()
        // com.apple.screenIsLocked fires ~170ms BEFORE CGSSessionScreenIsLocked flips to true!
        env.screenLocked = false
        let coord = UnlockCoordinator(env: env, settings: makeSettings())
        coord.handleScreenLocked()
        check(coord.state == .armed, "expected .armed immediately on com.apple.screenIsLocked")
        check(env.armRequests == 1, "expected initial unlock_arm sent")

        // Daemon replies not_locked while CGSSessionScreenIsLocked is still lagging false
        coord.handleDaemonStreamError(code: "not_locked", message: "Screen is not locked")
        check(
            env.scheduledAfter.count == 1,
            "must schedule bounded retry on early not_locked even while CGSSessionScreenIsLocked lags false"
        )

        // CGSSessionScreenIsLocked flips to true by the time retry fires -> re-arms!
        env.screenLocked = true
        let retry1 = env.scheduledAfter.removeFirst().block
        retry1()
        check(env.armRequests == 2, "expected retry to re-arm daemon once lock transition settles")
        check(coord.state == .armed, "expected state to remain .armed")

        // If another transient error schedules a retry, but user unlocks immediately, stale retry must abort
        coord.handleDaemonStreamError(code: "not_locked")
        check(env.scheduledAfter.count == 1, "expected second retry scheduled")
        let staleRetry = env.scheduledAfter.removeFirst().block
        env.screenLocked = false
        coord.handleScreenUnlocked()
        let armsBeforeStale = env.armRequests
        staleRetry()
        check(env.armRequests == armsBeforeStale, "unlock must cancel pending lock-transition retry")
        check(coord.state == .unlocked, "state must be .unlocked after screenIsUnlocked")
    }

    static func makeSettings() -> AppSettings {
        let suite = UserDefaults(suiteName: "io.xstation.xfinger.tests.\(UUID().uuidString)")!
        return AppSettings(defaults: suite)
    }

    static func testUnlockCoordinatorEmitsWillUnlockAndWakesSleepingDisplayBeforeTyping() {
        let env = MockCoordinatorEnvironment()
        env.screenLocked = true
        env.displayAsleep = true
        let coord = UnlockCoordinator(env: env, settings: makeSettings())
        coord.handleScreenLocked()
        env.trace.removeAll()

        coord.handleDaemonUnlockSecret("MyPass#42")
        check(
            env.trace == ["willUnlock", "wakeDisplay150ms", "typePassword+Return"],
            "expected strict order [willUnlock, wakeDisplay150ms, typePassword+Return], got \(env.trace)"
        )
    }

    static func testUnlockCoordinatorTripsCircuitBreakerAfterTwoFailedTypeAttempts() {
        let env = MockCoordinatorEnvironment()
        env.screenLocked = true
        let coord = UnlockCoordinator(env: env, settings: makeSettings())
        coord.handleScreenLocked()
        check(coord.state == .armed, "expected .armed")

        // First unlock_secret -> types password -> 1.5s check sees screen STILL locked -> 1 retry arm
        coord.handleDaemonUnlockSecret("WrongSync1")
        check(env.scheduledAfter.count == 1 && env.scheduledAfter[0].delay == 1.5, "expected 1.5s post-type check")
        let check1 = env.scheduledAfter.removeFirst().block
        check1()
        check(coord.typeAttemptsInCurrentLock == 1, "expected 1 attempt recorded")
        check(coord.state == .armed, "first failure allows 1 retry")

        // Second unlock_secret -> types password -> 1.5s check sees screen STILL locked -> trips circuit breaker!
        coord.handleDaemonUnlockSecret("WrongSync1")
        let check2 = env.scheduledAfter.removeFirst().block
        let armsBefore = env.armRequests
        check2()
        check(coord.typeAttemptsInCurrentLock == 2, "expected 2 attempts recorded")
        check(coord.state == .trippedForCurrentLock, "expected .trippedForCurrentLock after 2 failed injections")
        check(env.armRequests == armsBefore, "must NOT re-arm after tripping circuit breaker")

        // Even S0ix wake while tripped must NOT re-arm until screen unlocks
        coord.handleSystemDidWake()
        check(env.armRequests == armsBefore, "tripped breaker must block wake re-arm in same lock session")

        // Unlocking resets circuit breaker
        env.screenLocked = false
        coord.handleScreenUnlocked()
        check(coord.state == .unlocked && coord.typeAttemptsInCurrentLock == 0, "screenUnlocked must reset breaker")
    }

    static func testS0ixSystemWakeWhileLockedImmediatelyRearmsDaemon() {
        let env = MockCoordinatorEnvironment()
        env.screenLocked = true
        let coord = UnlockCoordinator(env: env, settings: makeSettings())
        coord.handleScreenLocked()
        env.trace.removeAll()

        coord.handleSystemDidWake()
        check(env.trace == ["cancel", "arm"], "S0ix wake while locked must cancel stale arm and immediately re-arm")
        check(coord.state == .armed, "expected .armed after S0ix wake")
    }

    static func testS0ixWakeTransientSensorUnavailableRetriesBounded() {
        let env = MockCoordinatorEnvironment()
        env.screenLocked = true
        let coord = UnlockCoordinator(env: env, settings: makeSettings())
        coord.handleScreenLocked()
        env.trace.removeAll()
        env.scheduledAfter.removeAll()

        // Simulate S0ix wake arriving slightly before FocalTechSPI D0 completes -> sensor_unavailable
        coord.handleDaemonStreamError(code: "sensor_unavailable")
        check(env.scheduledAfter.count == 1, "expected bounded retry scheduled on sensor_unavailable")
        let retry1 = env.scheduledAfter.removeFirst().block
        retry1()
        check(env.trace == ["arm"], "retry must re-arm daemon while still locked")
    }

    static func testRapidUnlockRelockIgnoresStale1500msTimer() {
        let env = MockCoordinatorEnvironment()
        env.screenLocked = true
        let coord = UnlockCoordinator(env: env, settings: makeSettings())
        coord.handleScreenLocked()
        coord.handleDaemonUnlockSecret("Pass#1")
        check(env.scheduledAfter.count == 1, "expected 1.5s post-type check scheduled")
        let staleTimer = env.scheduledAfter.removeFirst().block

        // User unlocks and immediately re-locks within 1.5s
        env.screenLocked = false
        coord.handleScreenUnlocked()
        env.screenLocked = true
        coord.handleScreenLocked()
        let armsAfterRelock = env.armRequests

        // Stale timer from the previous lock cycle fires -> must be ignored!
        staleTimer()
        check(env.armRequests == armsAfterRelock, "stale timer from prior lock epoch must not trigger extra arm")
        check(coord.state == .armed, "state must remain .armed")
    }

    static func testDaemonClientStreamCancelDoesNotDoubleCloseFd() {
        let sockPath = "/tmp/xf_cli_\(UUID().uuidString.prefix(12)).sock"
        unlink(sockPath)
        let lfd = socket(AF_UNIX, SOCK_STREAM, 0)
        check(lfd >= 0, "socket() failed")
        defer {
            close(lfd)
            unlink(sockPath)
        }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(sockPath.utf8CString)
        withUnsafeMutablePointer(to: &addr.sun_path) { sunPtr in
            let raw = UnsafeMutableRawPointer(sunPtr).assumingMemoryBound(to: CChar.self)
            for (i, b) in bytes.enumerated() { raw[i] = b }
        }
        let brc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(lfd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        check(brc == 0 && listen(lfd, 2) == 0, "bind/listen failed")

        let accepted = DispatchSemaphore(value: 0)
        let peerClosed = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            let cfd = accept(lfd, nil, nil)
            guard cfd >= 0 else { return }
            accepted.signal()
            var buf = [UInt8](repeating: 0, count: 256)
            while Darwin.recv(cfd, &buf, buf.count, 0) > 0 {}
            close(cfd)
            peerClosed.signal()
        }

        let client = DaemonClient(socketPath: sockPath)
        let token = client.startStream(XFRequest(op: "unlock_arm")) { _ in }
        check(accepted.wait(timeout: .now() + 2.0) == .success, "client should connect")
        check(token.hasNoSigPipeEnabled, "client socket must enable SO_NOSIGPIPE")
        token.cancel()
        token.cancel()
        check(peerClosed.wait(timeout: .now() + 2.0) == .success, "stream cancel must cleanly shut down socket")
    }

    static func main() {
        testASCIIKeyMapResolvesPrintablePasswordUnderAnyIME()
        testInjectorAbortsBeforeTypingOnUnmappableCharacter()
        testInjectorPacesReturnKeyForLockScreenSubmission()
        testUnlockCoordinatorRetriesEarlyNotLockedDuringLockTransition()
        testUnlockCoordinatorEmitsWillUnlockAndWakesSleepingDisplayBeforeTyping()
        testUnlockCoordinatorTripsCircuitBreakerAfterTwoFailedTypeAttempts()
        testS0ixSystemWakeWhileLockedImmediatelyRearmsDaemon()
        testS0ixWakeTransientSensorUnavailableRetriesBounded()
        testRapidUnlockRelockIgnoresStale1500msTimer()
        testDaemonClientStreamCancelDoesNotDoubleCloseFd()
        print("All 10 AppCoreTests passed")
    }
}
