import SwiftUI

extension View {
    @ViewBuilder
    func malachiCard(interactive: Bool = false) -> some View {
        let shape = RoundedRectangle(cornerRadius: 22, style: .continuous)
        if #available(macOS 26, *) {
            self.padding(16)
                .glassEffect(interactive ? .regular.interactive() : .regular, in: shape)
        } else {
            self.padding(16)
                .background(.thinMaterial, in: shape)
        }
    }

    @ViewBuilder
    func malachiProminent() -> some View {
        if #available(macOS 26, *) {
            self.buttonStyle(.glassProminent)
        } else {
            self.buttonStyle(.borderedProminent)
        }
    }

    @ViewBuilder
    func malachiGlassButton() -> some View {
        if #available(macOS 26, *) {
            self.buttonStyle(.glass)
        } else {
            self.buttonStyle(.bordered)
        }
    }

    @ViewBuilder
    func malachiWindowBackground() -> some View {
        if #available(macOS 26, *) {
            self.containerBackground(.clear, for: .window)
                .background {
                    LinearGradient(
                        colors: [
                            Color.accentColor.opacity(0.20),
                            Color.clear,
                            Color.blue.opacity(0.10),
                        ],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                    .ignoresSafeArea()
                }
        } else {
            self
        }
    }
}

struct GlassScreen<Content: View>: View {
    @ViewBuilder var content: Content

    var body: some View {
        ScrollView {
            content
                .padding(20)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .scrollContentBackground(.hidden)
    }
}
