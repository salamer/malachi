import SwiftUI

/// Keep the selected group and its current path visible while browsing nodes.
struct PoliciesView: View {
    @EnvironmentObject private var model: AppModel
    @State private var groupFilter = ""
    @State private var query = ""
    @State private var sort = Order.profile

    private enum Order: String, CaseIterable, Identifiable {
        case profile = "配置顺序", fastest = "延迟优先", name = "按名称"
        var id: Self { self }
    }

    private var groups: [GroupRow] {
        model.groups.filter {
            ($0.name != "GLOBAL" || model.mode == .global)
                && (groupFilter.isEmpty || $0.name.localizedCaseInsensitiveContains(groupFilter))
        }
    }

    private var selected: GroupRow? {
        groups.first(where: { $0.name == model.focusedGroup }) ?? groups.first
    }

    var body: some View {
        if !model.hasConfig {
            ContentUnavailableView {
                Label("尚未加载配置", systemImage: "point.3.connected.trianglepath.dotted")
            } description: {
                Text("导入 Surge 或 Clash 配置后，即可查看策略组和测速。")
            } actions: {
                Button("导入配置") { model.selectPage(.profiles) }
            }
        } else {
            HStack(spacing: 0) {
                groupColumn.frame(minWidth: 178, idealWidth: 212, maxWidth: 243)
                Divider()
                if let group = selected {
                    detail(group)
                } else {
                    ContentUnavailableView("没有匹配的策略组", systemImage: "magnifyingglass",
                        description: Text(groupFilter.isEmpty ? "可在全局模式中选择 GLOBAL 节点。" : "请尝试其他组名。"))
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .onChange(of: model.mode) { _, next in
                if next == .global { groupFilter = ""; model.focusedGroup = "GLOBAL" }
            }
            .onChange(of: selected?.name) { _, _ in query = "" }
        }
    }

    private var groupColumn: some View {
        VStack(spacing: 0) {
            TextField("搜索策略组", text: $groupFilter).textFieldStyle(.roundedBorder).padding(12)
            Divider()
            List(selection: Binding<String?>(get: { selected?.name }, set: { if let name = $0 { model.focusedGroup = name } })) {
                ForEach(groups) { group in
                    VStack(alignment: .leading, spacing: 3) {
                        Text(group.name).font(.body.weight(.medium)).lineLimit(1)
                        Text(summary(group)).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                    .padding(.vertical, 3)
                    .tag(group.name)
                }
            }
            .listStyle(.inset)
            Divider()
            HStack {
                Text("\(groups.count) 组").font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("全部测速") { model.test("") }.disabled(model.testing || model.busy)
            }.padding(12)
        }
    }

    private func summary(_ group: GroupRow) -> String {
        if group.kind == "load-balance" { return "负载均衡" }
        if group.now.isEmpty { return "等待测速" }
        return model.policyPath(group.name).dropFirst().joined(separator: " → ")
    }

    private func detail(_ group: GroupRow) -> some View {
        let names = visibleMembers(group)
        return VStack(alignment: .leading, spacing: 0) {
            HStack {
                VStack(alignment: .leading, spacing: 5) {
                    Text(group.name).font(.title2.weight(.semibold)).lineLimit(1)
                    Text("\(kindTitle(group.kind)) · \(group.memberCount) 个成员").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if model.testing { ProgressView().controlSize(.small) }
                Button(model.testing ? "测速中" : "本组测速") { model.test(group.name) }
                    .disabled(model.testing || model.busy)
            }.padding([.top,.horizontal], 16)
            HStack(spacing: 6) {
                Image(systemName: "arrow.triangle.branch").foregroundStyle(Color.accentColor)
                Text("当前").foregroundStyle(.secondary)
                Text(summary(group)).lineLimit(1).help(summary(group)).textSelection(.enabled)
            }.padding(.horizontal, 16).padding(.top, 10)
            if model.mode != .rule && group.name != "GLOBAL" {
                Text("当前使用\(model.mode.title)模式，此组的分流规则暂不生效。")
                    .font(.caption).foregroundStyle(.orange).padding(.horizontal, 16).padding(.top, 6)
            }
            HStack {
                TextField("搜索节点、协议或地区", text: $query).textFieldStyle(.roundedBorder)
                Picker("排序", selection: $sort) {
                    ForEach(Order.allCases) { Text($0.rawValue).tag($0) }
                }.labelsHidden().frame(width: 114)
            }.padding(16)
            Divider()
            if model.members[group.name] == nil {
                ProgressView("正在读取成员").frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if names.isEmpty {
                ContentUnavailableView("没有匹配的节点", systemImage: "magnifyingglass")
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(names, id: \.self) { name in
                            member(name, group: group)
                            Divider().padding(.leading, 46)
                        }
                    }
                }.id(group.name)
            }
            Divider()
            HStack {
                if model.testing {
                    Text("正在测试\(model.testTarget.isEmpty ? "全部节点" : model.testTarget)")
                } else if model.inspectedCount > 0 {
                    Text("上次测速完成 \(model.inspectedCount) 项")
                } else {
                    Text("点击成员切换策略，已建立的连接保持原出口。")
                }
                Spacer()
                Text("\(names.count) / \(group.memberCount)").monospacedDigit()
            }.font(.caption).foregroundStyle(.secondary).padding(12)
        }.frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func visibleMembers(_ group: GroupRow) -> [String] {
        var seen = Set<String>()
        var names = (model.members[group.name] ?? []).filter { name in
            guard seen.insert(name).inserted else { return false }
            return query.isEmpty || name.localizedCaseInsensitiveContains(query)
                || model.proxy(named: name)?.kind.localizedCaseInsensitiveContains(query) == true
        }
        switch sort {
        case .profile: break
        case .name: names.sort { $0.localizedStandardCompare($1) == .orderedAscending }
        case .fastest:
            names.sort { (model.proxy(named: $0)?.delayMs ?? UInt32.max) < (model.proxy(named: $1)?.delayMs ?? UInt32.max) }
        }
        return names
    }

    private func member(_ name: String, group: GroupRow) -> some View {
        let selected = group.now == name
        let proxy = model.proxy(named: name)
        let child = model.group(named: name)
        return HStack(spacing: 12) {
            Button {
                model.select(group: group.name, proxy: name)
            } label: {
                HStack(spacing: 12) {
                    Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle(selected ? Color.accentColor : Color.secondary)
                        .frame(width: 18)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(name).lineLimit(1).fontWeight(selected ? .semibold : .regular)
                        if let child {
                            Text("策略组 · \(summary(child))").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        } else if let proxy {
                            Text(kindTitle(proxy.kind) + (proxy.udp ? " · TCP / UDP" : " · TCP"))
                                .font(.caption).foregroundStyle(.secondary)
                        } else {
                            Text(name == "DIRECT" ? "直接连接" : "拒绝连接").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Spacer(minLength: 0)
                }.contentShape(Rectangle())
            }.buttonStyle(.plain).disabled(group.kind != "select" || model.busy)
            if let child {
                Button("查看组") { groupFilter = ""; model.focusedGroup = child.name }
                    .buttonStyle(.borderless)
            } else if let proxy {
                delay(proxy)
                Button { model.test(name) } label: { Image(systemName: "speedometer") }
                    .buttonStyle(.borderless).help("测试此节点").disabled(model.testing || model.busy)
            }
        }
        .padding(.vertical, 10).padding(.horizontal, 16)
        .background(selected ? Color.accentColor.opacity(0.08) : Color.clear)
    }

    @ViewBuilder private func delay(_ proxy: ProxyRow) -> some View {
        if let ms = proxy.delayMs {
            Text("\(ms) ms").monospacedDigit().foregroundStyle(ms < 300 ? Color.green : Color.orange)
        } else if !proxy.error.isEmpty {
            Text("失败").foregroundStyle(.red).help(proxy.error)
        } else {
            Text("未测").foregroundStyle(.secondary)
        }
    }
}
