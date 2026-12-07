# 17.5.1 下一步（2026-12-07 21:45 全面重写）

> 本文取代 2026-12-06 版。旧版的前提是「先拿到 APIs 地址」，那个前提已经解决了。

---

## 0. 当前起点

```
✅ WebContent 任意读写（稳定，slide=0x3028000）
✅ 地址表 78 项零错误
✅ 自建 worker 能把 stage1 骨架跑起来
✅ 日志双通道（页面转发 + fetch 直连，页面死了也有日志）
❌ 卡在 context 遍历（17.5.1 不登记 DedicatedWorker）
```

---

## 1. 立刻要做的：验证替代路线

页面恢复后，worker 会跑 R5 探针，输出：

```
PR0 sym=… ctx=… lenold=… vtab=… dl=…      每条 context 的信息
PR h-20 / h+0 / h+20 / h+60                表头与桶的原始数据
PRB0..f                                    16 个桶逐桶 dump
PRD                                        DefaultLoader 链 noPAC 走查
PRP selfload …                             替代路线探针
```

**判读三个问题**：

### 问题 A：`DefaultLoader → +0x18 → +0x58 → +0x28` 哪一环在 17.5.1 上是 0？

这条链是 `trigger_dlopen1` 的前提。每一环都要打出来。
- 全非 0 → 可以用，进问题 C
- 某一环是 0 → 说明 17.5.1 的 `DefaultLoader` 结构不同，需要按 dump 出的原始数据重新找偏移

### 问题 B：16 个桶里有没有 `0xfffe0000{1,2,3}…` 标记？

worker 的 `globalThis[0] = 0x11111111` 会以 `0xfffe000011111111` 的形式躺在 JS 对象里。
- 找到 → worker 在表里，只是 vtable 判据不对 → 改判据
- 找不到 → 确认 (a)：17.5.1 不登记 worker，走问题 C

### 问题 C：替代路线能不能成？

R5 的 `PRP selfload` 支线：用自己 `new OffscreenCanvas` 造 `ImageBuffer`，
实例化 `TTSMagicFirstPartyAudioUnit` 和 `AVSpeechSynthesisMarker`。
- 成功 → 绕过 context 遍历，直接进「损坏 CFBundle → 触发 dlopen」
- 失败 → 需要重新设计怎么让 WebContent 去 dlopen

---

## 2. 通用的验证纪律（每次改一处）

```
1. 改 rce_worker_p.js（只改一处）
2. node --check 必须 exit 0
3. Copy-Item 到 rce_worker_18.6.js
4. Invoke-WebRequest 确认服务器返回的长度变了
5. Start-Sleep 120，读 probe.log
6. 对比改动前后，判断是前进还是倒退
7. 倒退就立刻回退
```

**禁止**：
- 用 PowerShell 内联 `python -c`（引号和 `\n` 会被吃掉，反复踩坑）→ 用 Write 写 .py 文件
- 同时改多处（无法归因）
- 改 `rce_loader.js` / `rce_module.js` / `rce_worker_18.7.js` / `rce_module_18.5.js` / `rce_module_18.7.js` / `sbx1_main.js`（这 6 个被 `.enc` 覆盖供给，改磁盘无效）

---

## 3. 如果替代路线也不通

那就是 context 遍历和替代路线都堵死。剩下的选择：

### 选择一：找别的 dlopen 触发点

`rce_loader.js` 里的 `ImageBitmap.close()` 是靠 `createImageBitmap` → CG/ImageIO 路径触发 dlopen。
还有别的候选（都在 `__cstring` 里）：
`CoreSVG` / `PDFKit` / `ARKit` / `PhotosUI` / `NearField` / `AuthenticationServices` / `libWebKitSwift.dylib`

其中最具体的：`PAL::softLinkOTSVGOTSVGTableCreateFromData`（`0x1ea4d73a0`）
—— OT-SVG 字体首次渲染会 dlopen CoreSVG。**注意 `<svg>` 标签不触发**，要走字体路径。

### 选择二：不靠 dlopen，直接找别的签名 oracle

任何带 `pacda`/`pacia` 且寄存器可控的 gadget。这台设备的共享缓存 4 GB 都在手上，
可以离线系统性搜索。

### 选择三：接受现状

WebContent 内的任意读写已经拿到了。往上如果实在走不通，
就把「网页能读 WebContent 内存」当终点——能做到读 Safari 的 cookie、本地存储、页面内容。

---

## 4. 还没做的两件离线活

### 4.1 gadget 模式匹配（约 10 分钟）

JOC 线程的 7 个 gadget 在 21F90 上无法静态唯一定位。收尾办法：

1. 下载一份 18.4–18.7 的 IPSW，抽出它的 dyld 缓存
2. 对 18.x 的 7 个地址（如 `pacia_gadget_static=0x186b22620`）反汇编 ±0x40
3. 抄出指令字节模式
4. 用 `D:\Sandbox\ipsw-tool\dsc_offsets.py find <hex>` 在 21F90 上搜

**优先级不高**：`slow_fcall_1`（3 参数任意调用）不需要 gadget，
它靠 `gSecurityd` 重定向 + 页面 `iframe.contentDocument.write('1')` 触发。
gadget 只是稳定性优化。

### 4.2 沙盒逃逸的 17.5.1 偏移（大工程）

`sbx0_main.js` 有 162 个机型+版本 key，**全是 iOS 18.x**，没有 21F90。
需要自己逆：

```
GPUConnectionToWebProcess_CreateGraphicsContextGL
GPUConnectionToWebProcess_CreateRenderingBackend
InitializeConnection
ProcessOutOfStreamMessage
RemoteDisplayListRecorder_DrawGlyphs
RemoteRenderingBackend_ReleaseImageBuffer
RemoteRenderingBackend_ReleaseRenderingResource
SyncMessageReply
WebProcessProxy_GPUProcessConnectionDidBecomeUnresponsive
```

这些是 GPU 进程 IPC 的消息序号。可以静态从 17.5.1 的 WebKit 二进制里数出来
（消息序号 = 该消息在 `didReceiveMessage` 里的 switch 顺序）。

**但前提是能进 GPU 进程**——而 `CVE-2025-14174`（ANGLE OOB）在本机实测不成立，
所以进 GPU 进程这一跳本身就要另找。

---

## 5. 时间估计（2026-12-07 重估）

| 阶段 | 估计 | 依据 |
|---|---|---|
| 替代路线验证 | 1–3 天 | 代码已写好，等页面恢复 |
| 若替代路线失败，换触发点 | 1–2 周 | 有几个候选，逐个试 |
| slow_pacia / slow_fcall | 3–7 天 | 机制清楚（不需要 gadget） |
| 沙盒逃逸（若要做） | 3–6 周 | 无现成偏移 + 进 GPU 进程这一跳要另找 |
| 内核（若要做） | 更长 | 同上 |

**到「WebContent 内任意代码执行」：乐观 1 周内。**
**到「读照片/通讯录」：不确定，可能做不出来。**

---

## 6. 环境备忘

```
服务器    D:\DarkSword-Kit\launch.py serve   端口 18081
          根目录 D:\DarkSword-Kit\framework\payloads
隧道      https://cited-dated-syndrome-sells.trycloudflare.com
日志      D:\DarkSword-Kit\logs\probe.log
设备      iPhone16,1 / 17.5.1 (21F90) / UDID 00008130-000C28863C81001C
固件      D:\Sandbox\ipsw\iPhone16,1_17.5.1_21F90_Restore.ipsw (7.71 GB)
缓存      D:\Sandbox\ipsw-extract\21F90__iPhone16,1\ (4 GB)
解析工具  WSL Ubuntu 里的 /usr/local/bin/ipsw + D:\Sandbox\ipsw-tool\dsc_offsets.py
```

**WSL 脚本两个必踩的坑**：
- 偏移文件是 CRLF → 传进 WSL 前 `tr -d '\r'`
- `while read` 循环里调 `ipsw` 必须加 `< /dev/null`，否则它吃掉 stdin
