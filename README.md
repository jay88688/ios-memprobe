# ios-memprobe

最小 iOS 自测内存探测 App，用于提取 17.5.1 上 WebContent 侧链条所需的偏移。

只读**自己进程**的内存（`mach_task_self`），不需要任何特殊 entitlement 或越狱。

## 它做什么

1. 通过 `_dyld_image_name` 找到 `/usr/lib/system/libdyld.dylib` 的 `__TEXT` 基址
2. 用 `base - 0x1aeb47000` 算出 slide，并校验与共享缓存静态地址一致
3. 读 `gAPIs` 槽（`0x1e8f69f08 + slide`）与 `APIs` vtable 第 0 项（`0x1f1c28210 + slide`）
4. 全进程扫描「vtable 第 0 项去 PAC 后」的值，反查 `APIs` 对象实例的真实地址
5. 把结果打印在屏幕上，可一键复制

## 构建

GitHub Actions 自动编译（`macos-14` + XcodeGen + `xcodebuild`，不签名），产物是 `MemProbe.ipa`。

## 安装

用 Sideloadly（Windows）或 AltStore 配免费 Apple ID 签名安装，7 天有效。
