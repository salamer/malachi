import AppKit
import Combine

@MainActor
final class StatusMenu: NSObject, NSMenuDelegate {
    private weak var model: AppModel?
    private var item: NSStatusItem?
    private var ticket: AnyCancellable?
    private var policyMenus: [ObjectIdentifier: String] = [:]
    private var lastSymbol = ""

    func attach(_ model: AppModel) {
        self.model = model
        if item == nil {
            let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
            item.autosaveName = "MalachiStatus"
            item.button?.imagePosition = .imageLeading
            let menu = NSMenu()
            menu.delegate = self
            menu.autoenablesItems = false
            item.menu = menu
            self.item = item
        }
        ticket = model.$traffic.removeDuplicates().combineLatest(model.$running.removeDuplicates()).sink { [weak self] _ in
            Task { @MainActor in self?.refreshIcon() }
        }
        refreshIcon()
    }

    nonisolated func menuNeedsUpdate(_ menu: NSMenu) {
        MainActor.assumeIsolated {
            guard let model = self.model else { return }
            menu.removeAllItems()
            if menu === self.item?.menu {
                self.policyMenus.removeAll(keepingCapacity: true)
                self.fill(menu, model)
            } else if let name = self.policyMenus[ObjectIdentifier(menu)], let group = model.group(named: name) {
                self.fillMembers(menu, group, model)
            }
        }
    }

    private func refreshIcon() {
        guard let button = item?.button else { return }
        let running = model?.running ?? false
        let symbol = running ? "shield.lefthalf.filled" : "shield"
        if symbol != lastSymbol, let image = NSImage(systemSymbolName: symbol, accessibilityDescription: "Malachi") {
            lastSymbol = symbol
            image.isTemplate = true
            button.image = image
        }
        if running, let model {
            let title = " ↓\(shortRate(model.traffic.downloadSpeed)) ↑\(shortRate(model.traffic.uploadSpeed))"
            if button.title != title { button.title = title }
        } else if !button.title.isEmpty {
            button.title = ""
        }
    }

    private func fill(_ menu: NSMenu, _ model: AppModel) {
        let status = model.busy ? "正在处理…" : (model.running ? "运行中" : "已停止")
        menu.addItem(label(model.profileName.isEmpty ? status : "\(status) · \(model.profileName)"))
        let proxyEnabled = model.systemProxySupported && (model.running || model.systemProxy.enabled)
        menu.addItem(command("系统代理", enabled: proxyEnabled && !model.busy, checked: model.systemProxy.enabled) {
            model.setSystemProxy(!model.systemProxy.enabled)
        })
        if model.systemProxy == .restorePending {
            menu.addItem(command("恢复系统代理") { model.setSystemProxy(false) })
        }
        let modeItem = NSMenuItem(title: "出站模式（\(modeMenuTitle(model.mode))）", action: nil, keyEquivalent: "")
        let modeMenu = NSMenu(title: "出站模式")
        for mode in [OutboundMode.rule, .global, .direct] {
            modeMenu.addItem(command(modeMenuTitle(mode), checked: model.mode == mode) {
                model.setMode(mode)
            })
        }
        modeItem.submenu = modeMenu
        modeItem.isEnabled = model.hasConfig
        menu.addItem(modeItem)
        menu.addItem(command(model.running ? "停止" : "启动", enabled: !model.busy && (model.hasConfig || model.running)) {
            model.toggleRunning()
        })

        menu.addItem(.separator())
        menu.addItem(command("策略与测速…", enabled: model.hasConfig) { [weak self] in self?.open(.policies, model) })
        let groups = orderedGroups(model)
        if groups.isEmpty {
            menu.addItem(label(model.hasConfig ? "没有策略组" : "尚未加载配置"))
        } else {
            for group in groups {
                menu.addItem(policyItem(group, model))
            }
        }

        menu.addItem(.separator())
        menu.addItem(profileItem(model))
        if model.managed != nil {
            menu.addItem(command("检查托管配置更新…", enabled: !model.busy) { [weak self] in
                self?.open(.profiles, model)
                model.refreshManaged()
            })
        }
        menu.addItem(command("打开配置文件夹") {
            NSWorkspace.shared.open(model.configDirectory())
        })
        menu.addItem(command("重新加载配置文件", enabled: !model.profileName.isEmpty && !model.busy) {
            model.activateProfile(model.profileName)
        })

        menu.addItem(.separator())
        menu.addItem(connectionItem(model))
        menu.addItem(command("复制终端代理命令", enabled: model.running) { [weak self] in self?.copyProxyCommand(model) })
        let allowLan = (model.running ? model.active : model.configured).allowLan
        menu.addItem(command("允许来自局域网的连接", enabled: model.hasConfig && !model.busy, checked: allowLan) {
            model.setAllowLan(!allowLan)
        })
        menu.addItem(logLevelItem(model))
        menu.addItem(.separator())
        menu.addItem(command("打开主窗口") { [weak self] in self?.open(model.page, model) })
        menu.addItem(command("退出 Malachi") { NSApp.terminate(nil) })
    }

    private func orderedGroups(_ model: AppModel) -> [GroupRow] {
        model.groups.filter { group in
            if group.name == "GLOBAL" { return model.mode == .global }
            return true
        }.sorted { lhs, rhs in
            groupRank(lhs.kind) < groupRank(rhs.kind)
        }
    }

    private func groupRank(_ kind: String) -> Int {
        switch kind {
        case "select": 0
        case "url-test", "fallback", "load-balance": 1
        default: 2
        }
    }

    private func policyItem(_ group: GroupRow, _ model: AppModel) -> NSMenuItem {
        let item = NSMenuItem(title: group.name, action: nil, keyEquivalent: "")
        item.attributedTitle = groupTitle(group, model)
        let submenu = NSMenu(title: group.name)
        submenu.delegate = self
        submenu.autoenablesItems = false
        submenu.addItem(label("正在读取成员"))
        policyMenus[ObjectIdentifier(submenu)] = group.name
        item.submenu = submenu
        return item
    }

    // Only materialize the submenu the pointer actually enters.
    private func fillMembers(_ submenu: NSMenu, _ group: GroupRow, _ model: AppModel) {
        submenu.addItem(command("查看策略路径…") { [weak self] in
            model.focusedGroup = group.name
            self?.open(.policies, model)
        })
        let selectable = group.kind == "select"
        if selectable || group.kind == "url-test" || group.kind == "fallback" || group.kind == "load-balance" {
            submenu.addItem(command(selectable ? "测速" : "重新测速", enabled: !model.testing && !model.busy && model.hasConfig) {
                model.test(group.name)
            })
            submenu.addItem(.separator())
        }
        let names = model.members[group.name] ?? []
        if names.isEmpty {
            submenu.addItem(label(group.memberCount == 0 ? "没有成员" : "正在读取成员"))
        } else if selectable {
            for name in names {
                let node = command(name, enabled: !model.busy, checked: group.now == name) {
                    model.select(group: group.name, proxy: name)
                }
                node.attributedTitle = nodeTitle(name, model)
                submenu.addItem(node)
            }
        } else {
            for name in names {
                let node = label(name)
                node.attributedTitle = nodeTitle(name, model)
                node.state = group.now == name ? .on : .off
                submenu.addItem(node)
            }
        }
    }

    private func logLevelItem(_ model: AppModel) -> NSMenuItem {
        let item = NSMenuItem(title: "日志级别", action: nil, keyEquivalent: "")
        let submenu = NSMenu(title: "日志级别")
        let levels: [Malachi_V2_LogLevel] = [.debug, .info, .warning, .error, .silent]
        for level in levels {
            submenu.addItem(command(logTitle(level), checked: model.logLevel == level) {
                model.setLogLevel(level)
            })
        }
        item.submenu = submenu
        return item
    }

    private func profileItem(_ model: AppModel) -> NSMenuItem {
        let item = NSMenuItem(title: "配置", action: nil, keyEquivalent: "")
        let submenu = NSMenu()
        if model.profileFiles.isEmpty {
            submenu.addItem(label("没有已保存的配置"))
        }
        for name in model.profileFiles {
            submenu.addItem(command(name, checked: model.profileName == name) {
                model.activateProfile(name)
            })
        }
        submenu.addItem(.separator())
        submenu.addItem(command("导入或订阅…") { [weak self] in self?.open(.profiles, model) })
        item.submenu = submenu
        return item
    }

    private func connectionItem(_ model: AppModel) -> NSMenuItem {
        let item = NSMenuItem(title: "活动连接", action: nil, keyEquivalent: "")
        let submenu = NSMenu()
        let rows = model.connections.lazy.filter(\.active).prefix(8)
        if rows.isEmpty {
            submenu.addItem(label("没有活动连接"))
        }
        for connection in rows {
            submenu.addItem(command("关闭  \(connection.destination)  ·  \(connection.leaf)") {
                model.closeConnection(connection.id)
            })
        }
        submenu.addItem(.separator())
        submenu.addItem(command("查看全部连接") { [weak self] in self?.open(.connections, model) })
        item.submenu = submenu
        return item
    }

    private func modeMenuTitle(_ mode: OutboundMode) -> String {
        switch mode {
        case .rule: "规则判断"
        case .global: "全局连接"
        case .direct: "直接连接"
        }
    }

    private func groupTitle(_ group: GroupRow, _ model: AppModel) -> NSAttributedString {
        let current = group.kind == "load-balance" ? "负载均衡" : model.policyPath(group.name).dropFirst().joined(separator: " → ")
        let text = current.isEmpty ? group.name : "\(group.name)    \(current)"
        let attributed = NSMutableAttributedString(
            string: text,
            attributes: [
                .font: NSFont.menuFont(ofSize: 0),
                .foregroundColor: NSColor.labelColor,
            ]
        )
        if !current.isEmpty {
            let range = (text as NSString).range(of: current, options: .backwards)
            attributed.addAttributes([
                .foregroundColor: NSColor.secondaryLabelColor,
            ], range: range)
        }
        return attributed
    }

    private func nodeTitle(_ name: String, _ model: AppModel) -> NSAttributedString {
        let paragraph = NSMutableParagraphStyle()
        paragraph.tabStops = [NSTextTab(textAlignment: .right, location: 240, options: [:])]
        let proxy = model.proxy(named: name)
        let delay: String
        let color: NSColor
        if let ms = proxy?.delayMs {
            delay = "\(ms) ms"
            color = ms < 300 ? .systemGreen : .systemOrange
        } else if let proxy, !proxy.error.isEmpty {
            delay = "失败"
            color = .systemRed
        } else {
            delay = ""
            color = .labelColor
        }
        let text = delay.isEmpty ? name : "\(name)\t\(delay)"
        let attributed = NSMutableAttributedString(
            string: text,
            attributes: [
                .font: NSFont.menuFont(ofSize: 0),
                .paragraphStyle: paragraph,
                .foregroundColor: NSColor.labelColor,
            ]
        )
        if !delay.isEmpty {
            let range = (text as NSString).range(of: "\t\(delay)")
            if range.location != NSNotFound {
                let delayRange = NSRange(location: range.location + 1, length: delay.utf16.count)
                attributed.addAttributes([
                    .font: NSFont.monospacedDigitSystemFont(ofSize: 12, weight: .regular),
                    .foregroundColor: color,
                ], range: delayRange)
            }
        }
        return attributed
    }

    private func open(_ page: AppPage, _ model: AppModel) {
        if let present = model.present {
            present(page)
            return
        }
        model.selectPage(page)
        NSApp.activate()
        for window in NSApp.windows where window.canBecomeMain {
            window.makeKeyAndOrderFront(nil)
            break
        }
    }

    private func copyProxyCommand(_ model: AppModel) {
        let listen = model.running ? model.active : model.configured
        let http = listen.mixed != 0 ? listen.mixed : listen.http
        let socks = listen.mixed != 0 ? listen.mixed : listen.socks
        var parts: [String] = []
        if http != 0 {
            parts.append("export http_proxy=http://127.0.0.1:\(http)")
            parts.append("export https_proxy=http://127.0.0.1:\(http)")
        }
        if socks != 0 {
            parts.append("export all_proxy=socks5h://127.0.0.1:\(socks)")
        }
        guard !parts.isEmpty else {
            model.banner = "还没有可用的监听端口"
            return
        }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(parts.joined(separator: "; "), forType: .string)
        model.banner = "已复制终端代理命令"
    }

    private func label(_ title: String) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        item.isEnabled = false
        return item
    }

    private func command(
        _ title: String,
        enabled: Bool = true,
        checked: Bool = false,
        _ run: @escaping @MainActor () -> Void
    ) -> NSMenuItem {
        let box = MenuAction(run)
        let item = NSMenuItem(title: title, action: #selector(MenuAction.call), keyEquivalent: "")
        item.representedObject = box
        item.target = box
        item.isEnabled = enabled
        item.state = checked ? .on : .off
        return item
    }
}

@MainActor
private final class MenuAction: NSObject {
    let run: @MainActor () -> Void
    init(_ run: @escaping @MainActor () -> Void) { self.run = run }
    @objc func call() { MainActor.assumeIsolated { run() } }
}
