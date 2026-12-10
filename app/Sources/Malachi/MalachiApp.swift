import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    static var bridge: MalachiBridge?
    @MainActor static let status = StatusMenu()

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        Self.bridge?.shutdownBlocking()
        return .terminateNow
    }
}

private struct WindowOpener: View {
    @Environment(\.openWindow) private var openWindow
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Color.clear
            .frame(width: 0, height: 0)
            .onAppear {
                model.present = { page in
                    model.selectPage(page)
                    openWindow(id: "main")
                    NSApp.activate()
                }
            }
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
                .background(WindowOpener().environmentObject(model))
                .frame(minWidth: 960, minHeight: 640)
        }
        .defaultSize(width: 1120, height: 740)
        .commands {
            CommandGroup(replacing: .newItem) {}
        }

    }
}
