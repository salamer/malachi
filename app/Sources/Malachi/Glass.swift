import SwiftUI

extension View {
    func malachiCard(interactive: Bool = false) -> some View {
        self.padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(Color(nsColor: .controlBackgroundColor))
            }
    }

    func malachiProminent() -> some View {
        self.buttonStyle(.borderedProminent)
    }

    func malachiGlassButton() -> some View {
        self.buttonStyle(.bordered)
    }

    func malachiWindowBackground() -> some View {
        self.background(Color(nsColor: .windowBackgroundColor))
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
        .background(Color(nsColor: .windowBackgroundColor))
    }
}
