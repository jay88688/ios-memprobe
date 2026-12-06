# Coruna 的 PAC Bypass 机制（完整拆解）与 17.5.1 可用性

来源：`norahc-x/coruna-exploit-kit-analysis`
（`docs/05-exploits/06-implant-loader.md`、`05-macho-parser.md`）

---

## 1. 整条后半链的组成

Coruna 的 implant loader 拿到的前置条件是四样东西：

```
1. 任意读写原语            T.Dn.Pn
2. JIT-cage escape gadget  T.Dn.Yn     ← PAC bypass 的核心
3. RWX allocator           T.Dn.Fn     （JSC 的 ExecutableAllocator）
4. Mach-O parser           T.ce()      （JS 重实现的 dyld 符号解析）
+ ASLR slide
```

然后做六件事：

1. 组装 per-version、**PAC-aware** 的 ARM64 shellcode 模板
2. 解析原生符号（`dlsym` 的 JS 重实现）
3. **在 JIT cage 里分配 RWX**
4. 把打补丁后的 shellcode 和 Mach-O implant 写进去
5. **通过劫持的 WebAssembly call gateway 转移控制权**
6. 把 JS 侧状态机交给已经跑起来的原生 loader

---

## 2. PAC Bypass 的三段式

### 2.1 Gadget #1：从 `jitOperationList` 取一个合法签名指针

```javascript
const I = function(A, B) {
    for (let Q = 0; Q < w; Q++) {
        const M = g.ee(C + 16 * Q),                   // entry
              w = 8;
        if (D.Xe <= M && M <= D.Xe + D.Os - w
            && g.rr(M) === A && g.rr(M + 4) === B)
            return g.re(C + 16 * Q + 8);              // ← entry 的 PAC 签名 handler
    }
    return K.Vt.ut(0);
}(3532202541, 3609136205);                            // 0xD2A1B7AD, 0xD72A0EAD
```

- 符号：`_ZN3JSC16jitOperationListE`（JSC 的 JIT 操作表，每项 16 字节，`+8` 是 handler）
- 定位方式：不看名字，**按 handler 开头的两条 32 位 magic 指令匹配**
  （`0xD2A1B7AD`、`0xD72A0EAD`），这样跨版本仍然有效
- 读出的 `+8` 槽**本身就是 PAC 签名的**，所以是「内核认可的合法签名指针」

**这是整个 bypass 的种子。** 但它只能提供一个「已经签好的、指向某个 JSC 内部 handler」的指针，
不能拿它去签别的地址。

### 2.2 真正能签名的地方：`T.Dn.Yn` 暴露的原语

```javascript
const N = function(A, g, B) {
    const Q = g(gA.Vt.ut(A), gA.Vt.ut(B));            // 调上游 PAC-sign helper
    return new DA(Q.it, Q.et);
};
```

- `A.oe` —— IA-keyed 签名（指令指针）
- `A.sc` —— DA-keyed 签名（vtable 槽）

**`A = T.Dn.Yn` 是 `JIT-cage escape gadget`，它暴露 `oe` / `sc` 两个原语。**

这是 **CVE-2024-27834**（"JavaScriptCore PAC bypass via the JIT cage"）。

### 2.3 Gadget #2 / #3：按 iOS 版本扫库里的字节签名

```javascript
if (T.Dn.dn >= 170100)
    F = U("/System/Library/PrivateFrameworks/HomeSharing.framework/HomeSharing",
          [2852914152, 3533409297, 3609135441]), k = 56416;
else if (T.Dn.dn >= 170000)
    F = U("/System/Library/Frameworks/CoreML.framework/CoreML",
          [2852914152, 3532692689, 3609135441]), k = 34022;
...
s = N(F, A.oe.bind(A), E);    // E = 0x4911（PAC discriminator）
```

字节扫描器 `U(libraryPath, opcodeArray)`：在指定库的 `__TEXT.__text` 里
按 4 字节步进找连续匹配。

**17.5.1 的 `dn = 170501`，落在 `>= 170100` 分支** → 扫 HomeSharing，
签名 `[2852914152, 3533409297, 3609135441]`（`0xAA0F03F5, 0xD2A1B2D1, 0xD72A0E91`），
discriminator `k = 56416`。

---

## 3. 17.5.1 上能不能用

| 组件 | 17.5.1 状态 | 说明 |
|---|---|---|
| 任意读写（`T.Dn.Pn`） | ✅ 有 | 我们的 `L-RW` 已验证 |
| **`T.Dn.Yn`（JIT-cage escape）** | ❌ **没有** | 它依赖 **CVE-2024-27834**，修复于 **iOS 17.5** |
| `T.Dn.Fn`（RWX allocator） | ⚠️ 部分 | `ExecutableAllocator` 存在，但**分配需要函数调用 → 需要 PAC** |
| Mach-O parser | ✅ 可移植 | 纯 JS，只需任意读写 |
| `jitOperationList` 读 seed | ✅ 可以 | 只需任意读写，不需要漏洞 |

**关键阻塞点：`T.Dn.Yn` 没了。**

CVE-2024-27834 的修复版本列表明确包含 **iOS 17.5 / iPadOS 17.5**
（同时修 16.7.8、macOS 14.5、tvOS 17.5、watchOS 10.5）。**17.5.1 > 17.5，所以已修复。**

而没有 `A.oe` / `A.sc`，就没有能签任意地址的原语 ——
读出来的 seed（`jitOperationList` 的 handler）只能指向那一个固定函数，改不了目标。

---

## 4. 可以借鉴的部分

**能拿来的：**

1. **`jitOperationList` 的定位方式** —— 按 handler 开头两条 magic 指令匹配，
   不依赖符号名。这条在 17.5.1 上应该照样能扫到，且能读出一个合法签名指针。
2. **Mach-O parser 的纯 JS 实现思路** —— 我们自己重实现了大部分（`offsets_1751.js`），
   但它的 `__auth_got` 处理值得学：
   > The parser captures the address of `__auth_got` so the implant loader can read a
   > known-good signed pointer from it.
3. **`__auth_got` 作为签名指针来源** —— 每个外部符号的 PAC-signed GOT 槽都是
   「内核认可的合法指针」，可以直接读。
4. **WebAssembly call gateway 的思路** —— 劫持 Wasm 间接调用表来转移控制权。
   这是把「数据写」变成「控制流」的手段，不依赖 PAC（`jitr` 只检查范围）。

**不能拿来的：**

- `A.oe` / `A.sc`（签名原语本身）—— 依赖 CVE-2024-27834
- RWX 分配（`T.Dn.Fn`）—— 需要函数调用

---

## 5. 结论

**Coruna 的 PAC bypass 在 17.5.1 上不可复用。** 它的核心 `T.Dn.Yn` 就是
CVE-2024-27834，而 Apple 在 17.5 就修了 —— Coruna 覆盖到 17.2.1，正好卡在修复之前。

**17.5.1 的处境**：比 Coruna 覆盖的版本新（17.2.1），比 DarkSword 能用的版本旧
（DarkSword 走 `__AUTH` 的 `gAPIs`，而 17.5.1 那里是 COW 占位符）。
**夹在两个 kit 的缝隙里，两条现成的 PAC bypass 都用不上。**

**唯一还没试的**：`__auth_got` 里的签名指针 + Wasm call gateway 组合
—— 但缺少「能把任意地址签出来」的那一步，仍然不闭环。
