import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    static var bridge: MalachiBridge?

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        Self.bridge?.shutdownBlocking()
        return .terminateNow
    }
}

@main
struct MalachiApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup(id: "main") {
            RootView()
                .environmentObject(model)
                .frame(minWidth: 960, minHeight: 640)
        }
        .defaultSize(width: 1120, height: 740)
        .commands {
            CommandGroup(replacing: .newItem) {}
        }

        MenuBarExtra {
            MenuBarView()
                .environmentObject(model)
        } label: {
            Label {
                Text(model.running
                     ? "↓\(shortRate(model.traffic.downloadSpeed)) ↑\(shortRate(model.traffic.uploadSpeed))"
                     : "Malachi")
            } icon: {
                Image(systemName: model.running ? "shield.lefthalf.filled" : "shield")
            }
        }
        .menuBarExtraStyle(.window)
    }
}
