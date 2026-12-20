// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import Foundation

public enum UnlockCoordinatorState: Equatable {
    case unlocked
    case armed
    case injecting
    case trippedForCurrentLock
    case disabled
}

public protocol UnlockCoordinatorEnvironment: AnyObject {
    func isScreenCurrentlyLocked() -> Bool
    func isMainDisplayAsleep() -> Bool
    func emitWillUnlockNotification()
    func wakeDisplayAndWait150ms()
    func injectPassword(_ password: inout String) -> Result<Void, InjectorError>
    func startDaemonUnlockArm()
    func cancelDaemonUnlockArm()
    func scheduleAfter(_ seconds: TimeInterval, _ work: @escaping () -> Void)
}

public final class UnlockCoordinator {
    private static let maxTransientWakeRetries = 6
    private static let transientWakeRetryDelay: TimeInterval = 0.25

    private let env: UnlockCoordinatorEnvironment
    private let settings: AppSettings

    public private(set) var state: UnlockCoordinatorState = .unlocked
    public private(set) var typeAttemptsInCurrentLock: Int = 0
    private var lockEpoch: UInt64 = 0
    private var transientWakeRetries: Int = 0
    public var onStatusMessage: ((String) -> Void)?

    public init(env: UnlockCoordinatorEnvironment, settings: AppSettings = .shared) {
        self.env = env
        self.settings = settings
    }

    public func syncInitialState() {
        if env.isScreenCurrentlyLocked() {
            handleScreenLocked()
        } else {
            state = settings.autoUnlockEnabled ? .unlocked : .disabled
        }
    }

    public func setAutoUnlockEnabled(_ enabled: Bool) {
        settings.autoUnlockEnabled = enabled
        if !enabled {
            lockEpoch &+= 1
            transientWakeRetries = 0
            env.cancelDaemonUnlockArm()
            state = .disabled
        } else if env.isScreenCurrentlyLocked() && state != .trippedForCurrentLock {
            transientWakeRetries = 0
            state = .armed
            env.startDaemonUnlockArm()
        } else if !env.isScreenCurrentlyLocked() {
            state = .unlocked
        }
    }

    public func handleScreenLocked() {
        lockEpoch &+= 1
        typeAttemptsInCurrentLock = 0
        transientWakeRetries = 0
        guard settings.autoUnlockEnabled else {
            state = .disabled
            return
        }
        state = .armed
        env.startDaemonUnlockArm()
    }

    public func handleScreenUnlocked() {
        lockEpoch &+= 1
        typeAttemptsInCurrentLock = 0
        transientWakeRetries = 0
        env.cancelDaemonUnlockArm()
        state = settings.autoUnlockEnabled ? .unlocked : .disabled
    }

    public func handleSystemDidWake() {
        guard settings.autoUnlockEnabled else { return }
        guard state != .trippedForCurrentLock else { return }
        guard env.isScreenCurrentlyLocked() else {
            handleScreenUnlocked()
            return
        }
        // S0ix wake while locked: cancel stale pre-sleep arm and immediately re-arm so
        // a finger already resting on the power button captures right away.
        lockEpoch &+= 1
        transientWakeRetries = 0
        env.cancelDaemonUnlockArm()
        state = .armed
        env.startDaemonUnlockArm()
    }

    public func handleDaemonStreamError(code: String?, message: String? = nil) {
        guard settings.autoUnlockEnabled,
              state != .trippedForCurrentLock,
              state != .unlocked,
              state != .disabled else {
            return
        }

        switch code {
        case "sensor_unavailable", "daemon_unreachable", "session_lost", "ipc_error", "not_locked", "sensor_io":
            guard transientWakeRetries < Self.maxTransientWakeRetries else {
                onStatusMessage?(message ?? "指纹传感器暂未就绪，请手动输入密码")
                return
            }
            transientWakeRetries += 1
            let epochSnapshot = lockEpoch
            env.scheduleAfter(Self.transientWakeRetryDelay) { [weak self] in
                guard let self = self,
                      self.lockEpoch == epochSnapshot,
                      self.settings.autoUnlockEnabled,
                      self.state != .trippedForCurrentLock,
                      self.state != .unlocked,
                      self.state != .disabled else {
                    return
                }
                if self.transientWakeRetries > 2 && !self.env.isScreenCurrentlyLocked() {
                    self.state = .unlocked
                    return
                }
                self.state = .armed
                self.env.startDaemonUnlockArm()
            }

        case "backed_off", "password_outdated", "password_not_set", "keychain_error":
            state = .trippedForCurrentLock
            env.cancelDaemonUnlockArm()
            if let msg = message, !msg.isEmpty {
                onStatusMessage?(msg)
            }

        default:
            break
        }
    }

    public func handleDaemonUnlockSecret(_ secret: String) {
        var passwordCopy = secret
        defer {
            PasswordInjector.zeroOutString(&passwordCopy)
        }
        guard settings.autoUnlockEnabled,
              state != .trippedForCurrentLock,
              env.isScreenCurrentlyLocked() else {
            return
        }
        guard typeAttemptsInCurrentLock < XFingerConstants.maxTypeAttemptsPerLock else {
            state = .trippedForCurrentLock
            env.cancelDaemonUnlockArm()
            return
        }

        transientWakeRetries = 0
        state = .injecting

        // 1. Suppress PowerKeyDialog before waking or injecting
        env.emitWillUnlockNotification()

        // 2. Wake sleeping display if needed and wait 150ms for lock-screen field focus
        if env.isMainDisplayAsleep() {
            env.wakeDisplayAndWait150ms()
        }

        // 3. Inject password via ASCII keymap + private CGEventSource
        typeAttemptsInCurrentLock += 1
        let injectRes = env.injectPassword(&passwordCopy)
        if case .failure(let err) = injectRes {
            onStatusMessage?("密码自动输入失败（\(err)），请手动输入密码")
            state = .trippedForCurrentLock
            env.cancelDaemonUnlockArm()
            return
        }

        // 4. Verify unlock outcome after 1.5s; trip circuit breaker after 2 failed attempts
        let attemptSnapshot = typeAttemptsInCurrentLock
        let epochSnapshot = lockEpoch
        env.scheduleAfter(1.5) { [weak self] in
            guard let self = self, self.lockEpoch == epochSnapshot else { return }
            if !self.env.isScreenCurrentlyLocked() {
                self.typeAttemptsInCurrentLock = 0
                self.state = self.settings.autoUnlockEnabled ? .unlocked : .disabled
                return
            }
            if attemptSnapshot >= XFingerConstants.maxTypeAttemptsPerLock {
                self.state = .trippedForCurrentLock
                self.env.cancelDaemonUnlockArm()
                self.onStatusMessage?("连续自动输入未解锁，已暂停本次锁屏自动输入，请手输密码")
            } else if self.settings.autoUnlockEnabled {
                self.state = .armed
                self.env.startDaemonUnlockArm()
            }
        }
    }
}
