// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import AppKit
import ApplicationServices

final class StatusWindowController: NSWindowController, NSTableViewDataSource, NSTableViewDelegate {
    private let client: DaemonClient
    private let onToggleAutoUnlock: (Bool) -> Void
    private let onToggleMenuBarIcon: (Bool) -> Void

    private var fingers: [XFFingerRecord] = []
    private var activeStream: DaemonStreamToken?
    private var matchedFingerId: String?

    private let chipStatusLabel = NSTextField(labelWithString: "传感器状态：正在查询…")
    private let axStatusLabel = NSTextField(labelWithString: "辅助功能权限：检测中…")
    private let axGrantButton = NSButton(title: "打开辅助功能设置", target: nil, action: nil)
    private let autoUnlockCheckbox = NSButton(checkboxWithTitle: "锁屏与唤醒时自动指纹解锁", target: nil, action: nil)
    private let menuBarCheckbox = NSButton(checkboxWithTitle: "在菜单栏显示指纹图标", target: nil, action: nil)

    private let tableView = NSTableView()
    private let enrollButton = NSButton(title: "录入新手指…", target: nil, action: nil)
    private let renameButton = NSButton(title: "重命名…", target: nil, action: nil)
    private let deleteButton = NSButton(title: "删除所选", target: nil, action: nil)
    private let testTouchButton = NSButton(title: "触碰测试", target: nil, action: nil)
    private let cancelOpButton = NSButton(title: "取消当前操作", target: nil, action: nil)
    private let enrollProgress = NSProgressIndicator()
    private let feedbackLabel = NSTextField(labelWithString: "提示：每枚采集 \(XFingerConstants.enrollStages) 次（智能去重防漏扫：第 1 次自然对准中心，后续每次贴近微移 1~2 毫米）。")

    private let passwordStatusLabel = NSTextField(labelWithString: "解锁密码托管：未查询")
    private let passwordField = NSSecureTextField()
    private let savePasswordButton = NSButton(title: "校验并保存登录密码", target: nil, action: nil)

    init(
        client: DaemonClient,
        onToggleAutoUnlock: @escaping (Bool) -> Void,
        onToggleMenuBarIcon: @escaping (Bool) -> Void
    ) {
        self.client = client
        self.onToggleAutoUnlock = onToggleAutoUnlock
        self.onToggleMenuBarIcon = onToggleMenuBarIcon

        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 520, height: 540),
            styleMask: [.titled, .closable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        win.title = "XFinger — 电源键指纹解锁设置"
        win.isReleasedWhenClosed = false
        win.center()
        super.init(window: win)
        buildUI()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    private func buildUI() {
        guard let content = window?.contentView else { return }

        let rootStack = NSStackView()
        rootStack.orientation = .vertical
        rootStack.alignment = .leading
        rootStack.spacing = 14
        rootStack.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(rootStack)

        NSLayoutConstraint.activate([
            rootStack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 20),
            rootStack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -20),
            rootStack.topAnchor.constraint(equalTo: content.topAnchor, constant: 18),
            rootStack.bottomAnchor.constraint(lessThanOrEqualTo: content.bottomAnchor, constant: -18),
        ])

        // Section 1: Status & Permissions
        let statusBox = NSBox()
        statusBox.title = "1. 硬件与权限状态"
        statusBox.translatesAutoresizingMaskIntoConstraints = false
        let sStack = NSStackView()
        sStack.orientation = .vertical
        sStack.alignment = .leading
        sStack.spacing = 8
        sStack.translatesAutoresizingMaskIntoConstraints = false

        axGrantButton.target = self
        axGrantButton.action = #selector(requestAccessibility)
        let axRow = NSStackView(views: [axStatusLabel, axGrantButton])
        axRow.orientation = .horizontal
        axRow.spacing = 12

        autoUnlockCheckbox.target = self
        autoUnlockCheckbox.action = #selector(autoUnlockChanged)
        menuBarCheckbox.target = self
        menuBarCheckbox.action = #selector(menuBarIconChanged)

        sStack.addArrangedSubview(chipStatusLabel)
        sStack.addArrangedSubview(axRow)
        sStack.addArrangedSubview(autoUnlockCheckbox)
        sStack.addArrangedSubview(menuBarCheckbox)
        if let boxView = statusBox.contentView {
            boxView.addSubview(sStack)
            NSLayoutConstraint.activate([
                sStack.leadingAnchor.constraint(equalTo: boxView.leadingAnchor, constant: 10),
                sStack.trailingAnchor.constraint(equalTo: boxView.trailingAnchor, constant: -10),
                sStack.topAnchor.constraint(equalTo: boxView.topAnchor, constant: 8),
                sStack.bottomAnchor.constraint(equalTo: boxView.bottomAnchor, constant: -8),
            ])
        }
        rootStack.addArrangedSubview(statusBox)
        statusBox.widthAnchor.constraint(equalTo: rootStack.widthAnchor).isActive = true

        // Section 2: Finger Management
        let fingerBox = NSBox()
        fingerBox.title = "2. 指纹管理（最多 5 枚）"
        fingerBox.translatesAutoresizingMaskIntoConstraints = false
        let fStack = NSStackView()
        fStack.orientation = .vertical
        fStack.alignment = .leading
        fStack.spacing = 8
        fStack.translatesAutoresizingMaskIntoConstraints = false

        let col = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("label"))
        col.title = "已录入指纹"
        col.width = 430
        tableView.addTableColumn(col)
        tableView.headerView = nil
        tableView.dataSource = self
        tableView.delegate = self

        let scroll = NSScrollView()
        scroll.documentView = tableView
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        scroll.translatesAutoresizingMaskIntoConstraints = false
        scroll.heightAnchor.constraint(equalToConstant: 120).isActive = true

        for btn in [enrollButton, renameButton, deleteButton, testTouchButton, cancelOpButton] {
            btn.target = self
        }
        enrollButton.action = #selector(enrollClicked)
        renameButton.action = #selector(renameClicked)
        deleteButton.action = #selector(deleteClicked)
        testTouchButton.action = #selector(testTouchClicked)
        cancelOpButton.action = #selector(cancelOpClicked)
        cancelOpButton.isHidden = true

        let btnRow = NSStackView(views: [enrollButton, renameButton, deleteButton, testTouchButton, cancelOpButton])
        btnRow.orientation = .horizontal
        btnRow.spacing = 8

        enrollProgress.isIndeterminate = false
        enrollProgress.minValue = 0
        enrollProgress.maxValue = Double(XFingerConstants.enrollStages)
        enrollProgress.doubleValue = 0
        enrollProgress.translatesAutoresizingMaskIntoConstraints = false
        feedbackLabel.lineBreakMode = .byWordWrapping
        feedbackLabel.maximumNumberOfLines = 2

        fStack.addArrangedSubview(scroll)
        scroll.widthAnchor.constraint(equalTo: fStack.widthAnchor).isActive = true
        fStack.addArrangedSubview(btnRow)
        fStack.addArrangedSubview(enrollProgress)
        enrollProgress.widthAnchor.constraint(equalTo: fStack.widthAnchor).isActive = true
        fStack.addArrangedSubview(feedbackLabel)

        if let boxView = fingerBox.contentView {
            boxView.addSubview(fStack)
            NSLayoutConstraint.activate([
                fStack.leadingAnchor.constraint(equalTo: boxView.leadingAnchor, constant: 10),
                fStack.trailingAnchor.constraint(equalTo: boxView.trailingAnchor, constant: -10),
                fStack.topAnchor.constraint(equalTo: boxView.topAnchor, constant: 8),
                fStack.bottomAnchor.constraint(equalTo: boxView.bottomAnchor, constant: -8),
            ])
        }
        rootStack.addArrangedSubview(fingerBox)
        fingerBox.widthAnchor.constraint(equalTo: rootStack.widthAnchor).isActive = true

        // Section 3: Password Keychain Hosting
        let pwBox = NSBox()
        pwBox.title = "3. 登录密码托管（加密存储于 System.keychain）"
        pwBox.translatesAutoresizingMaskIntoConstraints = false
        let pStack = NSStackView()
        pStack.orientation = .vertical
        pStack.alignment = .leading
        pStack.spacing = 8
        pStack.translatesAutoresizingMaskIntoConstraints = false

        passwordField.placeholderString = "输入当前 macOS 登录密码"
        passwordField.translatesAutoresizingMaskIntoConstraints = false
        passwordField.widthAnchor.constraint(equalToConstant: 240).isActive = true
        savePasswordButton.target = self
        savePasswordButton.action = #selector(savePasswordClicked)
        let pwRow = NSStackView(views: [passwordField, savePasswordButton])
        pwRow.orientation = .horizontal
        pwRow.spacing = 10

        pStack.addArrangedSubview(passwordStatusLabel)
        pStack.addArrangedSubview(pwRow)

        if let boxView = pwBox.contentView {
            boxView.addSubview(pStack)
            NSLayoutConstraint.activate([
                pStack.leadingAnchor.constraint(equalTo: boxView.leadingAnchor, constant: 10),
                pStack.trailingAnchor.constraint(equalTo: boxView.trailingAnchor, constant: -10),
                pStack.topAnchor.constraint(equalTo: boxView.topAnchor, constant: 8),
                pStack.bottomAnchor.constraint(equalTo: boxView.bottomAnchor, constant: -8),
            ])
        }
        rootStack.addArrangedSubview(pwBox)
        pwBox.widthAnchor.constraint(equalTo: rootStack.widthAnchor).isActive = true
    }

    func presentAndRefresh() {
        NSApp.activate(ignoringOtherApps: true)
        showWindow(nil)
        window?.makeKeyAndOrderFront(nil)
        refreshState()
    }

    func refreshState() {
        let trusted = AXIsProcessTrusted()
        axStatusLabel.stringValue = trusted ? "辅助功能权限：已授权" : "辅助功能权限：未授权（锁屏自动输入必需）"
        axGrantButton.isHidden = trusted
        autoUnlockCheckbox.state = AppSettings.shared.autoUnlockEnabled ? .on : .off
        menuBarCheckbox.state = AppSettings.shared.showMenuBarIcon ? .on : .off

        client.send(XFRequest(op: "status")) { [weak self] evt in
            guard let self = self else { return }
            if evt.kind == "error" {
                self.chipStatusLabel.stringValue = "传感器状态：\(evt.message ?? "守护进程未连接")"
                return
            }
            if let chip = evt.chipName, evt.sensorPresent == true {
                self.chipStatusLabel.stringValue = "传感器状态：已就绪（\(chip)）"
            } else {
                self.chipStatusLabel.stringValue = "传感器状态：未检测到 FocalTechSPI 内核驱动"
            }
            self.fingers = evt.fingers ?? []
            self.tableView.reloadData()
            let pwReady = evt.passwordConfigured ?? false
            self.passwordStatusLabel.stringValue = pwReady
                ? "解锁密码托管：已加密就绪（修改系统密码后请在此同步更新）"
                : "解锁密码托管：尚未保存登录密码"
        }
    }

    func numberOfRows(in tableView: NSTableView) -> Int {
        return fingers.count
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        guard row >= 0 && row < fingers.count else { return nil }
        let rec = fingers[row]
        let text = (rec.id == matchedFingerId) ? "✓ \(rec.label)（刚刚匹配成功）" : rec.label
        let field = NSTextField(labelWithString: text)
        if rec.id == matchedFingerId {
            field.textColor = .systemGreen
        }
        return field
    }

    private func promptPasswordAndLabel(title: String, askLabel: Bool, defaultLabel: String = "") -> (password: String, label: String)? {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = "请输入当前 macOS 登录密码以确认操作："
        alert.addButton(withTitle: "确定")
        alert.addButton(withTitle: "取消")

        let stack = NSStackView()
        stack.orientation = .vertical
        stack.spacing = 8
        stack.frame = NSRect(x: 0, y: 0, width: 260, height: askLabel ? 62 : 28)

        let labelField = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        labelField.stringValue = defaultLabel
        labelField.placeholderString = "手指名称（如：右手拇指）"

        let secField = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        secField.placeholderString = "macOS 登录密码"

        if askLabel {
            stack.addArrangedSubview(labelField)
        }
        stack.addArrangedSubview(secField)
        alert.accessoryView = stack

        guard alert.runModal() == .alertFirstButtonReturn else { return nil }
        let pw = secField.stringValue
        secField.stringValue = ""
        guard !pw.isEmpty else { return nil }
        return (pw, labelField.stringValue)
    }

    @objc private func requestAccessibility() {
        _ = AXIsProcessTrustedWithOptions(["AXTrustedCheckOptionPrompt": true] as CFDictionary)
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility") {
            NSWorkspace.shared.open(url)
        }
    }

    @objc private func autoUnlockChanged() {
        onToggleAutoUnlock(autoUnlockCheckbox.state == .on)
    }

    @objc private func menuBarIconChanged() {
        onToggleMenuBarIcon(menuBarCheckbox.state == .on)
    }

    @objc private func enrollClicked() {
        guard fingers.count < XFingerConstants.maxFingersPerUser else {
            feedbackLabel.stringValue = "已达到 5 枚手指上限，请先删除旧指纹。"
            return
        }
        let suggested = "手指 \(fingers.count + 1)"
        guard var input = promptPasswordAndLabel(title: "录入新指纹", askLabel: true, defaultLabel: suggested) else {
            return
        }
        defer { PasswordInjector.zeroOutString(&input.password) }

        activeStream?.cancel()
        enrollProgress.doubleValue = 0
        cancelOpButton.isHidden = false
        feedbackLabel.stringValue = "正在初始化传感器…"

        let req = XFRequest(op: "enroll_start", label: input.label, password: input.password)
        activeStream = client.startStream(req) { [weak self] evt in
            guard let self = self else { return }
            switch evt.kind {
            case "enroll_progress":
                let prevStage = Int(self.enrollProgress.doubleValue)
                let nextStage = evt.stage ?? 0
                self.enrollProgress.doubleValue = Double(nextStage)
                self.feedbackLabel.stringValue = evt.message ?? "请轻触电源键指纹传感器…"
                if nextStage > prevStage {
                    NSSound(named: "Tink")?.play()
                }
            case "retry":
                self.feedbackLabel.stringValue = evt.message ?? "请调整手指位置再试一次"
                if evt.code == "duplicate" || evt.code == "too_far" || evt.code == "low_quality" {
                    NSSound(named: "Pop")?.play()
                }
            case "ok":
                self.enrollProgress.doubleValue = Double(XFingerConstants.enrollStages)
                self.cancelOpButton.isHidden = true
                self.feedbackLabel.stringValue = "录入完成：\(evt.label ?? "")"
                self.fingers = evt.fingers ?? self.fingers
                self.tableView.reloadData()
                NSSound(named: "Glass")?.play()
            case "error":
                self.cancelOpButton.isHidden = true
                self.feedbackLabel.stringValue = "录入中断：\(evt.message ?? evt.code ?? "错误")"
            default:
                break
            }
        }
    }

    @objc private func renameClicked() {
        let row = tableView.selectedRow
        guard row >= 0 && row < fingers.count else { return }
        let rec = fingers[row]
        let alert = NSAlert()
        alert.messageText = "重命名指纹"
        alert.addButton(withTitle: "保存")
        alert.addButton(withTitle: "取消")
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 240, height: 24))
        field.stringValue = rec.label
        alert.accessoryView = field
        guard alert.runModal() == .alertFirstButtonReturn else { return }

        client.send(XFRequest(op: "rename_finger", fingerId: rec.id, label: field.stringValue)) { [weak self] evt in
            guard let self = self else { return }
            if let updated = evt.fingers {
                self.fingers = updated
                self.tableView.reloadData()
            }
        }
    }

    @objc private func deleteClicked() {
        let row = tableView.selectedRow
        guard row >= 0 && row < fingers.count else { return }
        let rec = fingers[row]
        guard var input = promptPasswordAndLabel(title: "删除「\(rec.label)」", askLabel: false) else { return }
        defer { PasswordInjector.zeroOutString(&input.password) }

        client.send(XFRequest(op: "delete_finger", fingerId: rec.id, password: input.password)) { [weak self] evt in
            guard let self = self else { return }
            if evt.kind == "ok" {
                self.fingers = evt.fingers ?? []
                self.tableView.reloadData()
                self.feedbackLabel.stringValue = "已删除指纹：\(rec.label)"
            } else {
                self.feedbackLabel.stringValue = evt.message ?? "删除失败"
            }
        }
    }

    @objc private func testTouchClicked() {
        activeStream?.cancel()
        matchedFingerId = nil
        tableView.reloadData()
        cancelOpButton.isHidden = false
        feedbackLabel.stringValue = "请轻触电源键测试识别（10 秒超时）…"

        activeStream = client.startStream(XFRequest(op: "verify_test")) { [weak self] evt in
            guard let self = self else { return }
            if evt.kind == "matched" {
                self.matchedFingerId = evt.fingerId
                self.tableView.reloadData()
                self.feedbackLabel.stringValue = evt.message ?? "识别成功：\(evt.label ?? "")"
                NSSound(named: "Glass")?.play()
            } else if evt.kind == "retry" {
                self.matchedFingerId = nil
                self.tableView.reloadData()
                self.feedbackLabel.stringValue = evt.message ?? "未匹配到已录入指纹，请继续轻触测试…"
                if evt.code == "no_match" {
                    NSSound(named: "Pop")?.play()
                }
            } else {
                self.cancelOpButton.isHidden = true
                self.feedbackLabel.stringValue = evt.message ?? "测试已结束"
            }
        }
    }

    @objc private func cancelOpClicked() {
        activeStream?.cancel()
        activeStream = nil
        cancelOpButton.isHidden = true
        feedbackLabel.stringValue = "已取消当前传感器操作。"
    }

    @objc private func savePasswordClicked() {
        var pw = passwordField.stringValue
        passwordField.stringValue = ""
        defer { PasswordInjector.zeroOutString(&pw) }
        guard !pw.isEmpty else {
            passwordStatusLabel.stringValue = "请先在输入框输入当前登录密码"
            return
        }
        client.send(XFRequest(op: "password_set", password: pw)) { [weak self] evt in
            guard let self = self else { return }
            if evt.kind == "ok" {
                self.passwordStatusLabel.stringValue = "解锁密码托管：已通过校验并加密保存至 System.keychain"
            } else {
                self.passwordStatusLabel.stringValue = "保存失败：\(evt.message ?? "密码不正确")"
            }
        }
    }
}
