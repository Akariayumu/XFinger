// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import AppKit
import ApplicationServices
import CoreGraphics
import IOKit
import IOKit.pwr_mgt

private func logApp(_ message: String) {
    if let data = "[XFinger] \(message)\n".data(using: .utf8) {
        FileHandle.standardError.write(data)
    }
}

final class LiveUnlockEnvironment: UnlockCoordinatorEnvironment {
    private let client: DaemonClient
    private let injector = PasswordInjector()
    private var unlockStream: DaemonStreamToken?
    weak var coordinator: UnlockCoordinator?

    init(client: DaemonClient) {
        self.client = client
    }

    func isScreenCurrentlyLocked() -> Bool {
        if let dict = CGSessionCopyCurrentDictionary() as? [String: Any] {
            if let locked = dict["CGSSessionScreenIsLocked"] as? Bool, locked { return true }
            if let num = dict["CGSSessionScreenIsLocked"] as? NSNumber, num.boolValue { return true }
        }
        let myUid = getuid()
        let root = IORegistryGetRootEntry(kIOMainPortDefault)
        if root != IO_OBJECT_NULL {
            defer { IOObjectRelease(root) }
            if let prop = IORegistryEntryCreateCFProperty(root, "IOConsoleUsers" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? [[String: Any]] {
                for entry in prop {
                    let entryUid = (entry["kCGSSessionUserIDKey"] as? NSNumber)?.uint32Value
                    let onConsole = (entry["kCGSSessionOnConsoleKey"] as? NSNumber)?.boolValue ?? false
                    if entryUid == myUid && onConsole {
                        if let locked = entry["CGSSessionScreenIsLocked"] as? Bool { return locked }
                        if let num = entry["CGSSessionScreenIsLocked"] as? NSNumber { return num.boolValue }
                    }
                }
            }
        }
        return false
    }

    func isMainDisplayAsleep() -> Bool {
        return CGDisplayIsAsleep(CGMainDisplayID()) != 0
    }

    func emitWillUnlockNotification() {
        DistributedNotificationCenter.default().postNotificationName(
            Notification.Name(XFingerConstants.willUnlockNotification),
            object: nil,
            userInfo: nil,
            deliverImmediately: true
        )
    }

    private func declareLocalUserActivity() {
        var assertionID: IOPMAssertionID = 0
        _ = IOPMAssertionDeclareUserActivity(
            "XFinger Fingerprint Unlock" as CFString,
            kIOPMUserActiveLocal,
            &assertionID
        )
    }

    func wakeDisplayAndWait150ms() {
        declareLocalUserActivity()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/caffeinate")
        p.arguments = ["-u", "-t", "2"]
        try? p.run()
        usleep(150_000)
    }

    func injectPassword(_ password: inout String) -> Result<Void, InjectorError> {
        declareLocalUserActivity()
        // Wake & focus macOS Sequoia LockScreen SecureTextField with a benign Shift tap
        // (types zero characters if already focused, prevents first password char being swallowed)
        if let src = CGEventSource(stateID: .privateState),
           let down = CGEvent(keyboardEventSource: src, virtualKey: 56, keyDown: true),
           let up = CGEvent(keyboardEventSource: src, virtualKey: 56, keyDown: false) {
            down.flags = .maskShift
            down.post(tap: .cghidEventTap)
            usleep(6_000)
            up.flags = []
            up.post(tap: .cghidEventTap)
        }
        usleep(85_000)
        let res = injector.typePassword(&password)
        switch res {
        case .success:
            logApp("injected login keystrokes + Return")
        case .failure(let err):
            logApp("password injection failed: \(err)")
        }
        return res
    }

    func startDaemonUnlockArm() {
        unlockStream?.cancel()
        logApp("sending unlock_arm to daemon")
        unlockStream = client.startStream(XFRequest(op: "unlock_arm")) { [weak self] evt in
            guard let self = self else { return }
            if evt.kind == "unlock_secret", let secret = evt.password {
                logApp("received unlock_secret (finger=\(evt.fingerId ?? "?"))")
                self.coordinator?.handleDaemonUnlockSecret(secret)
            } else if evt.kind == "retry" {
                logApp("unlock retry: \(evt.code ?? "?")")
            } else if evt.kind == "error" {
                logApp("unlock stream error: \(evt.code ?? "?") (\(evt.message ?? ""))")
                self.coordinator?.handleDaemonStreamError(code: evt.code, message: evt.message)
            }
        }
    }

    func cancelDaemonUnlockArm() {
        unlockStream?.cancel()
        unlockStream = nil
    }

    func scheduleAfter(_ seconds: TimeInterval, _ work: @escaping () -> Void) {
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: work)
    }
}

@main
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let client = DaemonClient()
    private var liveEnv: LiveUnlockEnvironment!
    private var coordinator: UnlockCoordinator!
    private var statusItem: NSStatusItem?
    private var windowController: StatusWindowController!

    static func main() {
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        app.run()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
        liveEnv = LiveUnlockEnvironment(client: client)
        coordinator = UnlockCoordinator(env: liveEnv, settings: .shared)
        liveEnv.coordinator = coordinator

        windowController = StatusWindowController(
            client: client,
            onToggleAutoUnlock: { [weak self] enabled in
                self?.coordinator.setAutoUnlockEnabled(enabled)
            },
            onToggleMenuBarIcon: { [weak self] visible in
                AppSettings.shared.showMenuBarIcon = visible
                self?.syncMenuBarVisibility()
            }
        )

        let dnc = DistributedNotificationCenter.default()
        dnc.addObserver(
            self,
            selector: #selector(onScreenLocked(_:)),
            name: Notification.Name("com.apple.screenIsLocked"),
            object: nil,
            suspensionBehavior: .deliverImmediately
        )
        dnc.addObserver(
            self,
            selector: #selector(onScreenUnlocked(_:)),
            name: Notification.Name("com.apple.screenIsUnlocked"),
            object: nil,
            suspensionBehavior: .deliverImmediately
        )

        let wsnc = NSWorkspace.shared.notificationCenter
        wsnc.addObserver(
            self,
            selector: #selector(onSystemDidWake(_:)),
            name: NSWorkspace.didWakeNotification,
            object: nil
        )

        syncMenuBarVisibility()
        coordinator.syncInitialState()

        if CommandLine.arguments.contains("--open-settings") {
            windowController.presentAndRefresh()
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        windowController.presentAndRefresh()
        return false
    }

    private func syncMenuBarVisibility() {
        if AppSettings.shared.showMenuBarIcon {
            if statusItem == nil {
                let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
                item.button?.image = NSImage(systemSymbolName: "touchid", accessibilityDescription: "XFinger 指纹解锁")
                let menu = NSMenu()
                menu.delegate = self
                item.menu = menu
                statusItem = item
            }
        } else if let existing = statusItem {
            NSStatusBar.system.removeStatusItem(existing)
            statusItem = nil
        }
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        let openItem = NSMenuItem(title: "打开 XFinger 设置…", action: #selector(openSettingsWindow), keyEquivalent: ",")
        openItem.target = self
        menu.addItem(openItem)

        let toggleItem = NSMenuItem(title: "锁屏自动指纹解锁", action: #selector(toggleAutoUnlockFromMenu), keyEquivalent: "")
        toggleItem.target = self
        toggleItem.state = AppSettings.shared.autoUnlockEnabled ? .on : .off
        menu.addItem(toggleItem)

        menu.addItem(.separator())
        let axText = AXIsProcessTrusted() ? "辅助功能权限：已授权" : "辅助功能权限：未授权（点击打开）"
        let axItem = NSMenuItem(title: axText, action: AXIsProcessTrusted() ? nil : #selector(openSettingsWindow), keyEquivalent: "")
        axItem.target = self
        menu.addItem(axItem)

        menu.addItem(.separator())
        let quitItem = NSMenuItem(title: "退出 XFinger", action: #selector(quitApp), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)
    }

    @objc private func onScreenLocked(_ note: Notification) {
        logApp("com.apple.screenIsLocked -> arming")
        coordinator.handleScreenLocked()
    }

    @objc private func onScreenUnlocked(_ note: Notification) {
        logApp("com.apple.screenIsUnlocked -> disarmed")
        coordinator.handleScreenUnlocked()
    }

    @objc private func onSystemDidWake(_ note: Notification) {
        logApp("NSWorkspace.didWakeNotification")
        coordinator.handleSystemDidWake()
    }

    @objc private func openSettingsWindow() {
        windowController.presentAndRefresh()
    }

    @objc private func toggleAutoUnlockFromMenu() {
        let next = !AppSettings.shared.autoUnlockEnabled
        coordinator.setAutoUnlockEnabled(next)
    }

    @objc private func quitApp() {
        liveEnv.cancelDaemonUnlockArm()
        NSApp.terminate(nil)
    }
}
