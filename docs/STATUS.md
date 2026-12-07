# 17.5.1 方案一 · 当前状态（2026-12-07 21:40 全面重写）

> 本文取代 2026-12-06 20:05 版。旧版的「gAPIs 在 __AUTH 且 COW 读不到」「只剩 MemProbe 和盲扫两条路」等结论**已被推翻**，不要再参考。

---

## 一句话

**网页侧已经稳定拿到 WebContent 的任意读写，并且自建的 worker 能把整条 stage1 骨架跑起来；卡在「遍历 WebKit 执行环境上下文」这一步，因为 17.5.1 的上下文表不登记 DedicatedWorker。**

---

## 一、已经跑通的（全部真机验证，2026-12-07）

| 能力 | 证据 |
|---|---|
| **JSC RCE**（CVE-2025-43529 DFG store-barrier UAF） | worker 内 `MODW uaf: won at attempt 0`，多次复现 |
| **任意读写 + 关 GC** | `MODW prims ready, slide=3028000`、`gc disabled @ 0x…` |
| **自检通过** | `chk e0=0x3ff199999999999a`（精确等于 1.1 的位模式） |
| **地址表** | 78 项，三方独立验证，零错误 |
| **读地址保护** | `read-guard installed (0x100000000..0x300000000)`，越界返回 0 不崩 |
| **日志可见性** | `print` 接管 + `fetch(no-cors)` 直连，页面死了也能拿到日志 |
| **每轮时间** | 59 秒可用（原来只有 5 秒） |

### 1.1 地址表：78 项，零错误

三份独立来源交叉验证：

```
52 项表（来历不明）  +  offsets_1751.js（kit 自带，68 项，文件头写明 17.5.1/21F90）
                    +  我方从 IPSW 提取的 4 GB dyld 缓存独立推导
```

**修正的 4 个错值**：

| 项 | 错值 | 正确值 | 错值实际指向 |
|---|---|---|---|
| `libdyld__gAPIs` | `0x18eb09e08` | **`0x1e8f69f08`** | GeoServices `_GEOTransitServiceGapIsValid` |
| `dyld__RuntimeState_emptySlot` | `0x1aa398ebc` | **`0x1ab906270`** | SpringBoardUI 的 block |
| `dyld__dlopen_from_lambda_ret` | `0x1aa357318` | **`0x1ab8e1a04`** | ReminderKitInternal `__eh_frame` |
| `AVFAudio__cfstr_SystemLibraryTextToSpeech` | `0x1ad4906c8` | **`0x1f10f3218`** | `"ngCardViewController"` |

**`signPointer` 有两个，不要混**：

```
0x1ab8cf344  mach_o::ChainedFixupPointerOnDisk::Arm64e::signPointer   ← 成员函数，x0=this，本条路径要这个
0x1ab8ef810  dyld::signPointer                                        ← 自由函数，不是
```

### 1.2 gAPIs 的真相（推翻旧结论）

```
静态地址 0x1e8f69f08 —— libdyld.dylib 的 __DATA_DIRTY.__dyld4 第一项
静态值 = 0（bind fixup），运行期才被 dyld 填入 RuntimeState 指针
设备实测：运行时槽 0x1ebf91f08，读出的值 = 0x1009bdbc0（APIs 对象堆地址）
```

**不是 COW，读得到。** 旧版说「读到占位符/零页」是因为地址本身就是错的，
`0x18eb09e08` 是 GeoServices 的代码，当然读不出东西。

---

## 二、卡在哪

### 2.1 卡点一（已修）——未 noPAC 导致的写 0x20

```
defaultLoader: 0xae2b0001ffad50b0     ← PAC 签名指针，高位 0xae2b
dispatchSource: 0x0                   ← 裸 +0x18 读出后越界，被 read-guard 归零
（随后 p.write64(0x20, ...) → 进程死）
```

修法：凡是「读出来当指针继续用」的地方都必须 `.noPAC()`；
写之前先验证整条链每环都非 0。

### 2.2 卡点二（硬）——17.5.1 不登记 DedicatedWorker

只读探针 dump 的表头：

```
ctx-0x10 = 0x900000001  → u32 {1, 9}
ctx-0x8  = 0x100000000f → u32 {0xf, 0x10}
```

按 WTF HashTableImpl 解：`{keyCount=1, deletedCount=9, tableSizeMask=0xf, tableSize=0x10}`。

stride 0x30、值指针在 +0x20 —— **18.x 的布局假设成立**。
但 **keyCount=1**：表里只有 Document，没有 Worker。

而 `rce_loader.js:1004` 的 `prepare_dlopen_workers()` 确实创建了 2 个 Worker
（`new Worker(dlopen_worker_url)`，await 每个的第一条回信，`init` 带 `0x11111111*i` 标记），
且 `dlopen_workers_prepared` 确实送达 —— 两个 Worker 对象是健在的。

⇒ **17.5.1 只给带 identifier 的 context 登记，DedicatedWorker 不进表。**

**18.x 那条「遍历 context 表 → 找 worker 线程 → 劫持线程栈上的 Loader」的路线在本版无解。**

### 2.3 替代路线（已铺好，未验证）

不走 context 表，改成自己造 `ImageBuffer` 实例去实例化需要的两个类
（`TTSMagicFirstPartyAudioUnit` / `AVSpeechSynthesisMarker`）。
代码已部署（R5），等页面恢复后验证。

---

## 三、试过并已排除的（更新版）

| 出路 | 阻断原因 | 是否已定论 |
|---|---|---|
| 伪造/覆写 vtable 条目 | 124/124 槽都是 auth-rebase 链式指针，带地址绑定 | **定论**：不可行 |
| 复用 WebGL 连接发 IPC | `processOutOfStreamMessage` 末尾 `fcall(semaphore_signal)` 需函数调用 | 定论 |
| 写 JIT 代码页 | 需先调 `pthread_jit_write_protect_np` | 定论 |
| 关 JITCage | `canUseJITCage()` 读内核地址 | 定论 |
| `jitAllowList` 补丁 | `+8` 落在只读 `__TEXT`；且 `jitAllowList_once` 地址无法证实，盲写会杀进程 | **已跳过** |
| `_jitCagePtr` | 在 `__TEXT.__jsc_int`（r-x） | 定论 |
| `useSeparatedWXHeap` | iOS 上不存在 | 定论 |
| Wasm `call_indirect` | `jitr` 只允许 JIT 区 | 定论 |
| 劫持已签名指针 | PAC 绑定地址 | 定论 |
| **ANGLE OOB**（CVE-2025-14174） | 真机 `hits=0 changed=0 / 24` | **定论：17.5.1 无此 bug** |
| 盲扫堆找 `APIs` | 已不需要——固件包里查到了 | 废弃 |
| 遍历 context 表找 worker | 17.5.1 不登记 worker | **定论：本版无解** |

---

## 四、剩下要做的

### 路 A：替代路线（当前正在做）

```
自造 ImageBuffer 实例化类  →  NSBundle 表找 TextToSpeech.framework
  →  损坏 CFBundle  →  ImageBitmap.close() 触发 dlopen（已知可行）
  →  搜 dlopen 线程栈找 Loader(+0x78)  →  改 interpose 元数据
  →  第二次 dlopen  →  dyld 签名替换函数  →  读回签名好的 signPointer
  →  slow_pacia / slow_pacib  →  slow_fcall
```

**关键前提**：`ImageBitmap.close()` 触发 dlopen 这条路是 `rce_loader.js` 里现成的，
不依赖 context 遍历。但「改哪个 Loader 的元数据」需要能定位到正在 dlopen 的线程栈——
而原来靠 context 表找线程，现在没了。**这是路 A 尚未解决的核心问题。**

### 路 B：gadget 偏移

JOC 线程要的 7 个 gadget，在 21F90 上无法静态唯一定位（形状有 29,117 个候选中）。
**收尾办法**：拿任一份 18.4–18.7 缓存，对 18.x 的 7 个地址反汇编 ±0x40 抄模式串，
再用 `dsc_offsets.py find <hex>` 在 21F90 上搜。

**但注意**：`slow_fcall_1`（3 参数任意调用）**不需要 gadget**，
它靠 `gSecurityd` 重定向 + `invoker_arg`/`invoker_x0` + 页面 `iframe.contentDocument.write('1')` 触发。
所以 gadget 只是稳定性优化，不是必需。

---

## 五、公开资料的天花板（必须记住）

| 工具链 | 覆盖 | 对本机 |
|---|---|---|
| Coruna | 13.0 – 17.2.1 | 入口和 PAC bypass 都在 17.5 之前修掉 |
| DarkSword | 声称 17.x–18.x | **`sbx0_main.js` 的 162 个机型+版本 key 全是 iOS 18.x，无 21F90**；内核段同理 |
| CVE-2025-43529 | ≤26.1 | ✅ 可用（已用） |
| CVE-2025-14174 (ANGLE) | — | ❌ 本机无此 bug |

⇒ **跳沙盒和内核这两段，公开工具链都没有 17.5.1 的偏移**，要自己啃。

---

## 六、方案一在 17.5.1 的现实天花板

```
✅ 点链接 → 网页打开
✅ 网页拿到 WebContent 内存读写
✅ 网页在 WebContent 进程里执行任意代码（若路 A 通）
⚠️ 跳出 Safari 沙盒（读照片/通讯录/其他 App）—— 无现成偏移，需自研
❌ 内核权限（完整控制）—— 同上
```

**前三项如果打通，已经是纯网页能做到的极限。**

---

## 七、文件位置

```
D:\DarkSword-Kit\framework\payloads\
  rce_worker_p.js              自建 worker（UAF + DarkSword 骨架）
  rce_worker_18.6.js           部署副本（服务器只认这个名）
  rce_module_cve43529.js       页面模块（check_attempt 替换实现）
  rce_module_18.6.js           部署副本
  offsets_merged_21F90.js      78 项零错误地址表
  offsets_1751.js              kit 自带的 17.5.1 表（68 项）
  rce_worker.js                43 KB 未混淆参考源码
  index.html                   已去掉重放、保留 100s 循环

D:\Sandbox\ipsw-extract\21F90__iPhone16,1\   4 GB dyld 共享缓存
D:\Sandbox\ipsw-tool\dsc_offsets.py          缓存解析工具（可复现全部推导）
D:\Sandbox\ipsw\iPhone16,1_17.5.1_21F90_Restore.ipsw   7.71 GB 固件包

D:\AI-Workspace\ios-memprobe\docs\
  KNOWLEDGE-17.5.1.md          15 章完整知识库
  今日结果-20261207.md          人话版日报
  STATUS.md                    本文
  dsc-report.md                地址推导报告（31 KB）
```

---

## 八、当前阻塞

手机页面 2026-12-07 21:02 崩后 Safari 未自愈，需人工重开：

```
https://cited-dated-syndrome-sells.trycloudflare.com/
```

恢复后第一轮应看到：

```
merged offsets: 78 entries
prims ready, slide=3028000
read-guard installed
PR0 …
```
