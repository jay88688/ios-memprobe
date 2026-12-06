import SwiftUI
import UIKit

@main
struct MemProbeApp: App {
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}

struct ContentView: View {
    @State private var text = "tap Run probe"
    @State private var busy = false

    var body: some View {
        VStack(spacing: 12) {
            ScrollView {
                Text(text)
                    .font(.system(size: 10, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
            .frame(maxHeight: .infinity)

            HStack(spacing: 12) {
                Button {
                    guard !busy else { return }
                    busy = true
                    text = "running..."
                    DispatchQueue.global(qos: .userInitiated).async {
                        let r = Probe.run()
                        DispatchQueue.main.async {
                            text = r
                            busy = false
                        }
                    }
                } label: {
                    Text(busy ? "…" : "Run probe")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                }
                .buttonStyle(.borderedProminent)

                Button {
                    UIPasteboard.general.string = text
                } label: {
                    Text("Copy")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                }
                .buttonStyle(.bordered)
            }
        }
        .padding()
    }
}
