import SwiftUI
import UIKit

@main
struct MemProbeApp: App {
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}

struct ContentView: View {
    @State private var text = "点 Run probe 开始"
    @State private var busy = false
    @State private var status = ""

    var body: some View {
        VStack(spacing: 12) {
            if busy {
                Text(status)
                    .font(.system(size: 13, weight: .medium, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .foregroundStyle(.blue)
            }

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
                    status = "启动…"
                    text = ""
                    // 注入进度回调：扫描时每 16MB 刷一次界面
                    Probe.progress = { scanned, hits in
                        let mb = Double(scanned) / 1048576.0
                        DispatchQueue.main.async {
                            status = String(format: "扫描 %.1f MB · 命中 %d", mb, hits)
                        }
                    }
                    DispatchQueue.global(qos: .userInitiated).async {
                        let r = Probe.run()
                        DispatchQueue.main.async {
                            text = r
                            busy = false
                            status = ""
                        }
                    }
                } label: {
                    Text(busy ? "运行中…" : "Run probe")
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
