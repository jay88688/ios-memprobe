import Foundation
import Darwin
import MachO

/// Self-memory probe: dump offsets needed by the WebContent-side chain.
/// Reads its own process memory only (mach_task_self), no special entitlements.
enum Probe {

    // MARK: - Low level read of our own memory

    static func readU64(_ addr: UInt64) -> UInt64? {
        var value: UInt64 = 0
        var outSize: vm_size_t = 0
        let kr = withUnsafeMutablePointer(to: &value) { p -> kern_return_t in
            vm_read_overwrite(mach_task_self_,
                              vm_address_t(addr),
                              vm_size_t(MemoryLayout<UInt64>.size),
                              vm_address_t(UInt(bitPattern: p)),
                              &outSize)
        }
        return kr == KERN_SUCCESS ? value : nil
    }

    static func readBytes(_ addr: UInt64, _ count: Int) -> [UInt8]? {
        var buf = [UInt8](repeating: 0, count: count)
        var outSize: vm_size_t = 0
        let kr: kern_return_t = buf.withUnsafeMutableBytes { raw -> kern_return_t in
            guard let base = raw.baseAddress else { return KERN_FAILURE }
            return vm_read_overwrite(mach_task_self_,
                                     vm_address_t(addr),
                                     vm_size_t(count),
                                     vm_address_t(UInt(bitPattern: base)),
                                     &outSize)
        }
        return kr == KERN_SUCCESS ? buf : nil
    }

    // MARK: - Find a cached dylib image base

    /// Walk dyld image list and return the __TEXT base of the named image.
    static func imageBase(_ suffix: String) -> UInt64? {
        let count = _dyld_image_count()
        for i in 0..<count {
            guard let hdr = _dyld_get_image_header(i) else { continue }
            guard let namePtr = _dyld_get_image_name(i) else { continue }
            let name = String(cString: namePtr)
            if name.hasSuffix(suffix) {
                return UInt64(UInt(bitPattern: hdr))
            }
        }
        return nil
    }

    // MARK: - Scan all readable regions for a u64 value

    struct Hit { let address: UInt64; let region: String }

    static func scanForU64(_ needle: UInt64, limit: Int = 8) -> [Hit] {
        var hits: [Hit] = []
        var address: vm_address_t = 0
        let maxAddr: vm_address_t = 0x0000_1000_0000_0000  // well inside user space

        while address < maxAddr && hits.count < limit {
            var info = vm_region_basic_info_64()
            var infoCount = mach_msg_type_number_t(MemoryLayout<vm_region_basic_info_64>.size / MemoryLayout<integer_t>.size)
            var objectName: mach_port_t = 0
            var regionSize: vm_size_t = 0

            let kr = withUnsafeMutablePointer(to: &info) { ptr -> kern_return_t in
                ptr.withMemoryRebound(to: integer_t.self, capacity: Int(infoCount)) { intPtr in
                    vm_region_64(mach_task_self_,
                                 &address,
                                 &regionSize,
                                 VM_REGION_BASIC_INFO_64,
                                 intPtr,
                                 &infoCount,
                                 &objectName)
                }
            }
            if kr != KERN_SUCCESS { break }
            defer { address += regionSize }

            guard regionSize > 0 else { continue }
            // only read-only or read-write pages
            let prot = info.protection
            guard (prot & VM_PROT_READ) != 0 else { continue }
            // skip huge regions we cannot allocate fully; walk in 1 MB chunks
            let chunk: vm_size_t = 1024 * 1024
            var cursor = address
            let end = address + regionSize
            while cursor < end && hits.count < limit {
                let span = min(chunk, end - cursor)
                if let bytes = readBytes(UInt64(cursor), Int(span)) {
                    var i = 0
                    let n = bytes.count - 8
                    while i <= n {
                        var v: UInt64 = 0
                        withUnsafeMutableBytes(of: &v) { dst in
                            dst.copyBytes(from: bytes[i..<(i + 8)])
                        }
                        if v == needle {
                            hits.append(Hit(address: UInt64(cursor) + UInt64(i),
                                            region: String(format: "0x%llx-0x%llx prot=%u",
                                                           UInt64(address), UInt64(end), prot)))
                            if hits.count >= limit { break }
                        }
                        i += 8
                    }
                }
                cursor += span
            }
        }
        return hits
    }

    // MARK: - Main entry

    /// 由 ContentView 注入的进度回调（默认空实现）
    nonisolated(unsafe) static var progress: (UInt64, Int) -> Void = { _, _ in }

    static func run() -> String {
        var out: [String] = []
        func line(_ s: String) { out.append(s) }

        line("== ios-memprobe ==")
        let osv = ProcessInfo.processInfo.operatingSystemVersion
        line("iOS \(osv.majorVersion).\(osv.minorVersion).\(osv.patchVersion)")

        guard let dyldBase = imageBase("/usr/lib/system/libdyld.dylib") else {
            line("libdyld.dylib not found")
            return out.joined(separator: "\n")
        }
        line(String(format: "libdyld __TEXT base = 0x%llx", dyldBase))

        let slide = dyldBase &- 0x1aeb47000
        line(String(format: "slide (base - static) = 0x%llx", slide))

        // static vaddrs (17.5.1 21F90, from dyld_shared_cache)
        let stGapisSlot: UInt64 = 0x1e8f69f08
        let stApisVtablePage: UInt64 = 0x1f1c28200
        let stApisVtableFn: UInt64 = 0x1f1c28210

        let rtGapisSlot = stGapisSlot &+ slide
        let rtVtablePage = stApisVtablePage &+ slide
        let rtVtableFn = stApisVtableFn &+ slide

        line(String(format: "gAPIs slot   rt = 0x%llx", rtGapisSlot))
        line(String(format: "APIs vtable  rt = 0x%llx (page) / 0x%llx (fn0)", rtVtablePage, rtVtableFn))

        if let v = readU64(rtGapisSlot) {
            line(String(format: "  *(gAPIs slot) = 0x%llx", v))
        } else {
            line("  *(gAPIs slot) = READ FAILED")
        }

        if let f0 = readU64(rtVtableFn) {
            line(String(format: "  *(vtable fn0) = 0x%llx", f0))
            line(String(format: "     noPAC      = 0x%llx", f0 & 0x7fffffffff))
        } else {
            line("  *(vtable fn0) = READ FAILED")
        }

        // Scan the whole process for the vtable function-0 pointer.
        // A real C++ object stores vptr = &vtable[0]; on arm64e it is PAC-signed,
        // so look for the un-signed low bits pattern by comparing masked values.
        line("")
        line("scanning for vptr (noPAC == 0x" + String(format: "%llx", rtVtableFn & 0x7fffffffff) + ") ...")

        let wantNoPac = rtVtableFn & 0x7fffffffff
        var found: [Hit] = []
        var address: vm_address_t = 0
        let maxAddr: vm_address_t = 0x0000_1000_0000_0000
        var scanned: UInt64 = 0

        while address < maxAddr && found.count < 6 {
            var info = vm_region_basic_info_64()
            var infoCount = mach_msg_type_number_t(MemoryLayout<vm_region_basic_info_64>.size / MemoryLayout<integer_t>.size)
            var objectName: mach_port_t = 0
            var regionSize: vm_size_t = 0
            let kr = withUnsafeMutablePointer(to: &info) { ptr -> kern_return_t in
                ptr.withMemoryRebound(to: integer_t.self, capacity: Int(infoCount)) { intPtr in
                    vm_region_64(mach_task_self_, &address, &regionSize,
                                 VM_REGION_BASIC_INFO_64, intPtr, &infoCount, &objectName)
                }
            }
            if kr != KERN_SUCCESS { break }
            defer { address += regionSize }
            guard regionSize > 0, (info.protection & VM_PROT_READ) != 0 else { continue }

            let chunk: vm_size_t = 1024 * 1024
            var cursor = address
            let end = address + regionSize
            while cursor < end && found.count < 6 {
                let span = min(chunk, end - cursor)
                if let bytes = readBytes(UInt64(cursor), Int(span)) {
                    scanned &+= UInt64(span)
                    if scanned % (16 * 1024 * 1024) < UInt64(span) {
                        Probe.progress(scanned, found.count)
                    }
                    var i = 0
                    let n = bytes.count - 8
                    while i <= n {
                        var v: UInt64 = 0
                        withUnsafeMutableBytes(of: &v) { dst in
                            dst.copyBytes(from: bytes[i..<(i + 8)])
                        }
                        if (v & 0x7fffffffff) == wantNoPac {
                            found.append(Hit(address: UInt64(cursor) + UInt64(i),
                                             region: String(format: "0x%llx prot=%u", UInt64(address), info.protection)))
                        }
                        i += 8
                    }
                }
                cursor += span
            }
        }

        line(String(format: "scanned ~%.1f MB, hits=%d", Double(scanned) / 1048576.0, found.count))
        for h in found {
            line(String(format: "  vptr @ 0x%llx  (object base 0x%llx)  %@",
                        h.address, h.address &- 0, h.region))
            // dump first 0x100 bytes of the candidate object
            if let obj = readBytes(h.address, 0x20) {
                let hex = obj.map { String(format: "%02x", $0) }.joined()
                line("    head: " + hex)
            }
        }

        line("")
        line("done")
        return out.joined(separator: "\n")
    }
}
