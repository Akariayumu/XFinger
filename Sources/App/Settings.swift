// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import Foundation

public final class AppSettings {
    public static let shared = AppSettings()

    private let defaults: UserDefaults
    private let kAutoUnlock = "io.xstation.xfinger.autoUnlockEnabled"
    private let kShowMenuBar = "io.xstation.xfinger.showMenuBarIcon"

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    public var autoUnlockEnabled: Bool {
        get {
            if defaults.object(forKey: kAutoUnlock) == nil { return true }
            return defaults.bool(forKey: kAutoUnlock)
        }
        set {
            defaults.set(newValue, forKey: kAutoUnlock)
        }
    }

    public var showMenuBarIcon: Bool {
        get {
            if defaults.object(forKey: kShowMenuBar) == nil { return true }
            return defaults.bool(forKey: kShowMenuBar)
        }
        set {
            defaults.set(newValue, forKey: kShowMenuBar)
        }
    }
}
