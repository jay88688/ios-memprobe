# 拿到 APIs 地址之后：完整执行步骤

> 前置：MemProbe 跑出 `vptr @ 0x????????`，那个地址就是 `dyld4::APIs` 对象基址。
> 本文记录从那一刻起的每一步，以及 WebContent 与 sbx0（GPU）的差异在哪。

---

## 0. 立刻要读的三个字段

`APIs` 继承 `dyld4::RuntimeState`，字段偏移（NashTech Part 2 给出，待真机验证）：

```js
const apis  = <MemProbe 给出的 vptr 地址>;
const lock  = read64(apis + 0x70);   // RuntimeState::runtimeStateLock
const buf   = apis + 0xb8;           // InterposeTupleAll::_buffer 的地址
const size  = apis + 0xc0;           // InterposeTupleAll::_size 的地址
```

**第一次读就把这三个值记下来**，它们是 interpose 的全部输入。

验证方法：
- `lock` 应该是一个有效指针（指向 `os_unfair_lock` 或 `Lock`），不是 0，也不在零页
- `*(buf)` 应该是一个堆指针或 0（空 Vector 时 `_buffer` 为 null 或指向小分配）
- `*(size)` 在空 Vector 时应该是 0

---

## 1. Interpose 机制（原理）

dyld 解析符号时，会遍历 `RuntimeState::interposeTupleAll`（一个
`Vector<InterposeTupleAll>`）。每条记录描述「把某个 dylib 的某个符号，替换成另一个地址」。

一个 `InterposeTupleAll` 的结构（`dyld4::InterposeTupleAll`）：

```
struct InterposeTupleAll {
    uintptr_t replacement;   // 替换成什么
    uintptr_t onlyLibrary;   // 只对哪个 image 生效
    uintptr_t neverLibrary;  // 对哪个 image 不生效
};
```

而 `Vector<T>` 的布局是：

```
struct Vector {
    T*   _buffer;    // +0x00
    ...              // 中间还有别的字段（allocator 等）
    size_t _size;    // 某个偏移
};
```

**关键**：NashTech 说的 `_buffer` 在 `RuntimeState + 0xb8`、`_size` 在 `+0xc0`，
是 `interposeTupleAll` 这个 `Vector` 成员自身的地址，不是 `Vector` 内部字段的地址。
所以 `read64(apis + 0xb8)` 读出来的是 `Vector::_buffer`（指针），
`read64(apis + 0xc0)` 读出来的是 `Vector::_size`。

---

## 2. 攻击流程（NashTech 描述的三阶段）

### 阶段 1：把 `_buffer` 改成受控地址

利用 `dlopen_from` 调用期间栈上的一个 `Vector<T>` 副本：

1. 在某个线程上触发 `dlopen`（见第 4 节：WebContent 怎么触发）
2. 该线程在 `dlopen_from` 里挂起（用 `thread_suspend` 或者等它阻塞在锁上）
3. 扫描该线程栈，找 `dlopen_from_lambda_ret` 的返回地址（`0x1bc70da04` 或 `0x1bc70da3c`）
4. 在返回地址下方的栈帧里找到那个 `Vector` 局部变量
5. 改写它的 `_allocator` 指向 `apis + 0xb8 - 0x10`，让后续的
   `Allocator::free()` 变成对 `_buffer` 的受控写

### 阶段 2：写 `_buffer`

`Allocator::free(ptr)` 会把 `ptr` 写进 allocator 的 freelist。
让 `free()` 的目标是 `apis + 0xb8`，于是 `_buffer` 被改成我们控制的值。

### 阶段 3：写 `_size`

同样手法改 `apis + 0xc0`，让 `_size` 变成一个足够大的数（比如 256）。

然后 dyld 下次解析符号时，会把 `_buffer` 指向的内存当作 256 条
`InterposeTupleAll` 处理。

### 阶段 4：塞记录，换出 signPointer

把 `InterposeTupleAll` 数组填成：

```
{ replacement: <我们的目标>, onlyLibrary: <libdyld>, neverLibrary: 0 }
```

具体要换出的三个符号（NashTech 列出的）：
- `dlopen` → 0x193376a40
- `dlsym` → 0x191ae0c28
- `signPointer` → `0x1ab8ef810`（`dyld4::signPointer`）

**换出 `signPointer` 是最终目的**：拿到它的地址后，就能给任意指针做 PACIA/PACIB 签名。

---

## 3. 关键常量（已算好）

```
dyld4::signPointer                  0x1ab8ef810
RuntimeState::emptySlot             静态 0x1ab906270 / 运行时 0x1bc732270
dlopen_from_lambda_ret              0x1bc70da04 / 0x1bc70da3c
dlopen                              0x193376a40
dlsym                               0x191ae0c28
pacia gadget（pacia x16,x17;
              mov x0,x16; ret）     0x186b22620 静态 / 0x199450620 运行时
```

---

## 4. WebContent 与 sbx0 的差异（最大的未知）

**sbx0 跑在 GPU 进程里**，它 `new StreamClientConnection` 时自己调 `dlopen`
（通过 `fcall(mach_port_allocate)` 等），所以 `dlopen_from` 的栈帧就在它自己的线程上。

**WebContent 不是这样。** 这里没有现成的 `dlopen` 调用点在等我们。可能的触发方式：

| 触发器 | 可行性 | 说明 |
|---|---|---|
| `RTCPeerConnection` | 中 | WebRTC 库是延迟加载的，构造 PeerConnection 可能触发 `dlopen` |
| `new Worker()` | 中 | 创建 Worker 时可能加载额外库 |
| `WebAssembly.compile` | 低 | Wasm 引擎通常在 JSC 里，不额外 dlopen |
| `NFC`/`Bluetooth` API | 低 | 需要权限 |
| `navigator.share` | 低 | 可能触发 App 扩展加载 |

**这条路需要在真机上实测**：先拿 `APIs` 地址，再试这几个触发器，
在每个触发器执行期间用 `read64` 扫自己进程的线程栈，找 `dlopen_from_lambda_ret`。

**如果都触发不了 `dlopen`**，那 interpose 这条路在 WebContent 里就不通，
需要换思路（比如劫持 `RuntimeState` 里其他会被高频访问的函数指针）。

---

## 5. 如果 interpose 走不通的备选

拿到 `APIs` 地址之后，除了 interpose 还有别的用法：

### 5.1 直接改 `RuntimeState` 里的函数指针表

`RuntimeState` 有若干虚函数（vtable 在 `0x202a54200`，实际是 `APIs` 的 vtable）。
改 vtable 本身需要写 `__DATA_CONST`（可能只读），但可以改对象里的**函数指针字段**。

### 5.2 劫持 `gAPIs` 本身

`gAPIs` 槽（`0x1e8f69f08`）在 `__AUTH`，如果可写（COW 私有副本可写），
直接把它指向我们伪造的 `APIs` 对象。但伪造对象需要满足所有后续调用，风险高。

### 5.3 找 `APIs` 里指向 dyld 代码的已签名指针

`APIs` 对象内部可能存有已签名的函数指针（比如回调）。劫持调用点而不是改指针本身。

---

## 6. 待办清单（按顺序）

- [ ] MemProbe 跑出 `vptr @ 0x...`
- [ ] 用这个地址读 `+0x70`、`+0xb8`、`+0xc0`，记录实际值
- [ ] 确认 `+0xb8` 和 `+0xc0` 是不是 `_buffer` / `_size`（用 `Vector` 的语义验证）
- [ ] 在 WebContent 里找到一个能触发 `dlopen` 的调用点
- [ ] 用 `read64` 扫线程栈，验证能找到 `dlopen_from_lambda_ret`
- [ ] 实现 allocator 劫持（阶段 1-3）
- [ ] 塞 interpose 记录，验证 `signPointer` 被换出
- [ ] 用 `signPointer` 给 `pacia` gadget 签名
- [ ] 建立 `slow_fcall`
- [ ] 回到沙盒逃逸
