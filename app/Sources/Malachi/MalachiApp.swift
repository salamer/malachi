import SwiftUI

@main
struct MalachiApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup(id: "main") {
            RootView()
                .environmentObject(model)
                .frame(minWidth: 920, minHeight: 620)
        }
        .defaultSize(width: 1100, height: 720)
        .commands {
            CommandGroup(replacing: .newItem) {}
        }

        MenuBarExtra {
            MenuBarView()
                .environmentObject(model)
        } label: {
            Label {
                Text(model.snapshot.running
                     ? "↓\(shortRate(model.snapshot.traffic.downloadSpeed)) ↑\(shortRate(model.snapshot.traffic.uploadSpeed))"
                     : "Malachi")
            } icon: {
                Image(systemName: model.snapshot.running ? "shield.lefthalf.filled" : "shield")
            }
        }
        .menuBarExtraStyle(.window)
    }

    private func shortRate(_ value: UInt64) -> String {
        let units = ["B", "K", "M", "G"]
        var amount = Double(value)
        var index = 0
        while amount >= 1024 && index < units.count - 1 {
            amount /= 1024
            index += 1
        }
        if index == 0 { return "\(value)\(units[index])" }
        return String(format: "%.0f%@", amount, units[index])
    }
}
