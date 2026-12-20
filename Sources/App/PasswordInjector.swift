// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import Carbon
import CoreGraphics
import Darwin
import Foundation

public struct KeyStroke: Equatable {
    public let keyCode: CGKeyCode
    public let flags: CGEventFlags

    public init(keyCode: CGKeyCode, flags: CGEventFlags) {
        // Never allow Command modifier in password injection
        let sanitized = flags.rawValue & ~CGEventFlags.maskCommand.rawValue
        self.keyCode = keyCode
        self.flags = CGEventFlags(rawValue: sanitized)
    }
}

public enum InjectorError: Error, Equatable {
    case emptyPassword
    case keyMapUnavailable
    case unmappableCharacter
    case eventPostFailed
}

public protocol KeyEventPosting {
    func postKey(keyCode: CGKeyCode, keyDown: Bool, flags: CGEventFlags) -> Bool
    func sleepMicroseconds(_ us: UInt32)
}

public final class CGEventKeySink: KeyEventPosting {
    public init() {}

    public func postKey(keyCode: CGKeyCode, keyDown: Bool, flags: CGEventFlags) -> Bool {
        guard let src = CGEventSource(stateID: .privateState),
              let evt = CGEvent(keyboardEventSource: src, virtualKey: keyCode, keyDown: keyDown) else {
            return false
        }
        let safeFlags = CGEventFlags(rawValue: flags.rawValue & ~CGEventFlags.maskCommand.rawValue)
        evt.flags = safeFlags
        evt.post(tap: .cghidEventTap)
        return true
    }

    public func sleepMicroseconds(_ us: UInt32) {
        usleep(us)
    }
}

public final class PasswordInjector {
    private static let returnKeyCode: CGKeyCode = 36
    private let sink: KeyEventPosting
    private let keyMapProvider: () -> [Character: KeyStroke]

    public init(
        sink: KeyEventPosting = CGEventKeySink(),
        keyMapProvider: @escaping () -> [Character: KeyStroke] = { PasswordInjector.buildASCIIKeyMap() }
    ) {
        self.sink = sink
        self.keyMapProvider = keyMapProvider
    }

    public static func zeroOutString(_ str: inout String) {
        var utf8 = Array(str.utf8)
        if !utf8.isEmpty {
            utf8.withUnsafeMutableBufferPointer { buf in
                if let base = buf.baseAddress {
                    _ = memset_s(base, buf.count, 0, buf.count)
                }
            }
        }
        str = String(repeating: "\0", count: utf8.count)
        str.removeAll(keepingCapacity: false)
    }

    public static func buildASCIIKeyMap() -> [Character: KeyStroke] {
        var result: [Character: KeyStroke] = [:]

        if let inputSource = TISCopyCurrentASCIICapableKeyboardLayoutInputSource()?.takeRetainedValue(),
           let rawLayoutPtr = TISGetInputSourceProperty(inputSource, kTISPropertyUnicodeKeyLayoutData) {
            let layoutData = unsafeBitCast(rawLayoutPtr, to: CFData.self)
            if let bytePtr = CFDataGetBytePtr(layoutData) {
                let layoutPtr = UnsafeRawPointer(bytePtr).assumingMemoryBound(to: UCKeyboardLayout.self)
                let kbdType = UInt32(LMGetKbdType())
                let modifierCombos: [(UInt32, CGEventFlags)] = [
                    (0, []),
                    (UInt32(shiftKey >> 8), .maskShift),
                    (UInt32(optionKey >> 8), .maskAlternate),
                    (UInt32((shiftKey | optionKey) >> 8), [.maskShift, .maskAlternate]),
                ]

                for (modBits, cgFlags) in modifierCombos {
                    for code in UInt16(0)..<UInt16(128) {
                        var deadKeyState: UInt32 = 0
                        var chars = [UniChar](repeating: 0, count: 4)
                        var actualLen: Int = 0
                        let status = UCKeyTranslate(
                            layoutPtr,
                            code,
                            UInt16(kUCKeyActionDown),
                            modBits,
                            kbdType,
                            OptionBits(kUCKeyTranslateNoDeadKeysBit),
                            &deadKeyState,
                            chars.count,
                            &actualLen,
                            &chars
                        )
                        if status == noErr && actualLen == 1 {
                            let scalarVal = UInt32(chars[0])
                            if scalarVal >= 0x20 && scalarVal <= 0x7E,
                               let scalar = UnicodeScalar(scalarVal) {
                                let ch = Character(scalar)
                                if result[ch] == nil {
                                    result[ch] = KeyStroke(keyCode: CGKeyCode(code), flags: cgFlags)
                                }
                            }
                        }
                    }
                }
            }
        }

        if result.count < 94 {
            // Standard US ANSI fallback for headless test sessions if TIS layout omitted any printable ASCII
            for (ch, stroke) in usANSIFallbackMap() where result[ch] == nil {
                result[ch] = stroke
            }
        }
        return result
    }

    private static func usANSIFallbackMap() -> [Character: KeyStroke] {
        let normal: [(Character, CGKeyCode)] = [
            ("a", 0), ("s", 1), ("d", 2), ("f", 3), ("h", 4), ("g", 5), ("z", 6), ("x", 7),
            ("c", 8), ("v", 9), ("b", 11), ("q", 12), ("w", 13), ("e", 14), ("r", 15),
            ("y", 16), ("t", 17), ("1", 18), ("2", 19), ("3", 20), ("4", 21), ("6", 22),
            ("5", 23), ("=", 24), ("9", 25), ("7", 26), ("-", 27), ("8", 28), ("0", 29),
            ("]", 30), ("o", 31), ("u", 32), ("[", 33), ("i", 34), ("p", 35), ("l", 37),
            ("j", 38), ("'", 39), ("k", 40), (";", 41), ("\\", 42), (",", 43), ("/", 44),
            ("n", 45), ("m", 46), (".", 47), (" ", 49), ("`", 50),
        ]
        let shifted: [(Character, CGKeyCode)] = [
            ("A", 0), ("S", 1), ("D", 2), ("F", 3), ("H", 4), ("G", 5), ("Z", 6), ("X", 7),
            ("C", 8), ("V", 9), ("B", 11), ("Q", 12), ("W", 13), ("E", 14), ("R", 15),
            ("Y", 16), ("T", 17), ("!", 18), ("@", 19), ("#", 20), ("$", 21), ("^", 22),
            ("%", 23), ("+", 24), ("(", 25), ("&", 26), ("_", 27), ("*", 28), (")", 29),
            ("}", 30), ("O", 31), ("U", 32), ("{", 33), ("I", 34), ("P", 35), ("L", 37),
            ("J", 38), ("\"", 39), ("K", 40), (":", 41), ("|", 42), ("<", 43), ("?", 44),
            ("N", 45), ("M", 46), (">", 47), ("~", 50),
        ]
        var map: [Character: KeyStroke] = [:]
        for (ch, kc) in normal { map[ch] = KeyStroke(keyCode: kc, flags: []) }
        for (ch, kc) in shifted { map[ch] = KeyStroke(keyCode: kc, flags: .maskShift) }
        return map
    }

    public func typePassword(_ password: inout String) -> Result<Void, InjectorError> {
        defer {
            Self.zeroOutString(&password)
        }
        guard !password.isEmpty else {
            return .failure(.emptyPassword)
        }
        let keyMap = keyMapProvider()
        guard !keyMap.isEmpty else {
            return .failure(.keyMapUnavailable)
        }

        var plannedStrokes: [KeyStroke] = []
        plannedStrokes.reserveCapacity(password.count)
        for ch in password {
            guard let stroke = keyMap[ch] else {
                plannedStrokes.removeAll()
                return .failure(.unmappableCharacter)
            }
            plannedStrokes.append(stroke)
        }
        defer {
            plannedStrokes.removeAll()
        }

        for stroke in plannedStrokes {
            guard sink.postKey(keyCode: stroke.keyCode, keyDown: true, flags: stroke.flags) else {
                return .failure(.eventPostFailed)
            }
            sink.sleepMicroseconds(6_000)
            guard sink.postKey(keyCode: stroke.keyCode, keyDown: false, flags: stroke.flags) else {
                return .failure(.eventPostFailed)
            }
            sink.sleepMicroseconds(12_000)
        }

        // Submit login password with Return (keyCode 36, zero modifiers)
        guard sink.postKey(keyCode: Self.returnKeyCode, keyDown: true, flags: []) else {
            return .failure(.eventPostFailed)
        }
        sink.sleepMicroseconds(8_000)
        guard sink.postKey(keyCode: Self.returnKeyCode, keyDown: false, flags: []) else {
            return .failure(.eventPostFailed)
        }
        return .success(())
    }
}
