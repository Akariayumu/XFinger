// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import Darwin
import Foundation

if geteuid() != 0 {
    FileHandle.standardError.write("xfingerd must run as root (LaunchDaemon io.xstation.xfingerd)\n".data(using: .utf8)!)
    exit(1)
}

let server = DaemonSocketServer()
server.runForever()
