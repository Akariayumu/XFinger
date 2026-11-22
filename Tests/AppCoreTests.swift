// SPDX-License-Identifier: BSD-3-Clause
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

    static func main() {
        testASCIIKeyMapResolvesPrintablePasswordUnderAnyIME()
        testInjectorAbortsBeforeTypingOnUnmappableCharacter()
        testUnlockCoordinatorEmitsWillUnlockAndWakesSleepingDisplayBeforeTyping()
        testUnlockCoordinatorTripsCircuitBreakerAfterTwoFailedTypeAttempts()
        testS0ixSystemWakeWhileLockedImmediatelyRearmsDaemon()
        print("All 5 AppCoreTests passed")
    }
}
