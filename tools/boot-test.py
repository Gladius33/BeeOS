"""Require real guest protection checks and precise page fault witnesses."""
import subprocess
import sys

CASES = [("bee", 33), ("bee-ro", 67), ("bee-nx", 69),
         ("bee-null", 71), ("bee-rodata", 73), ("bee-bad-mmap", 35),
         ("bee-smp2", 33), ("bee-smp4", 33), ("bee-smp-timeout", 35), ("bee-dmar", 35), ("bee-dmar-bridge", 35),
         ("bee-dmar-edu", 35), ("bee-vtd-lab", 33), ("bee-vtd-lab-wrong", 35),
         ("bee-vtd-dual-lab", 33), ("bee-vtd-dual-missing", 35), ("bee-dmar-dual", 35)]

def run_case(name, expected):
    cpus = {"bee-smp2": "2", "bee-smp4": "4", "bee-smp-timeout": "4"}.get(name, "1")
    fixture = name in ("bee-vtd-lab", "bee-vtd-lab-wrong")
    wrong_fixture = name == "bee-vtd-lab-wrong"
    dual = name in ("bee-vtd-dual-lab", "bee-vtd-dual-missing")
    iommu = name in ("bee-dmar", "bee-dmar-bridge", "bee-dmar-edu", "bee-dmar-dual") or fixture or dual
    machine = "q35,accel=tcg" if iommu else "pc,accel=tcg"
    cmd = ["qemu-system-x86_64", "-machine", machine, "-cpu", "qemu64,+nx",
           "-m", "128M", "-smp", cpus, "-display", "none", "-monitor", "none",
           "-serial", "stdio", "-no-reboot", "-no-shutdown", "-nic", "none",
           "-device", "isa-debug-exit,iobase=0xf4,iosize=4", "-kernel",
           f"build/{'bee-vtd-dual-lab' if dual else 'bee-vtd-lab' if fixture else 'bee' if iommu else name}.bin"]
    if iommu:
        cmd.extend(["-device", "intel-iommu,intremap=on" if name == "bee-vtd-dual-lab" else "intel-iommu"])
    if name in ("bee-dmar-edu", "bee-vtd-lab", "bee-vtd-dual-lab", "bee-vtd-dual-missing", "bee-dmar-dual"):
        cmd.extend(["-device", "edu,addr=0x4"])
    if name in ("bee-vtd-dual-lab", "bee-dmar-dual"):
        cmd.extend(["-device", "edu,addr=0x5"])
    if name == "bee-dmar-bridge":
        cmd.extend(["-device", "pcie-root-port,id=rp1,bus=pcie.0,addr=0x5",
                    "-device", "pci-testdev,bus=rp1"])
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=30, check=False)
    except subprocess.TimeoutExpired as exc:
        print((exc.stdout or b"").decode(errors="replace"))
        sys.exit(f"{name}: guest timed out")
    log = r.stdout.decode(errors="replace")
    print(f"=== {name} ===\n{log}")
    markers = ["BEE:RUST64", "BEE:CAPS:PASS", "BEE:TRIPHYLAX:MODEL:PASS", "BEE:WX:PASS"]
    if dual:
        markers.extend(["BEE:MMAP:PASS", "BEE:VTD:DUAL:FLAG", "BEE:DMAR:INVENTORY:PASS",
                        "BEE:VTD:CAPS:PASS", "BEE:VTD:ROOT:PASS", "BEE:PCI:TOPOLOGY:PASS",
                        "BEE:DMAR:PATH_AUDIT:PASS"])
        forbidden = ["BEE:EDU:", "BEE:BOOT:PASS", "BEE:VTD:TE:PASS", "BEE:VTD:FIXTURE:",
                     "BEE:FRAMES:PASS", "BEE:DMAR:DECLARED_COVERAGE:PASS", "BEE:IRQ:PASS"]
        if name == "bee-vtd-dual-lab":
            markers.extend(["BEE:VTD:DUAL:IDENTITY_PASS", "BEE:PCI:BME:PASS",
                            "BEE:PCI:BME_RECHECK:PASS", "BEE:ECAM:IDENTITY_PASS", "BEE:VTD:DUAL:CONTROL_PASS", "BEE:VTD:INVALIDATE:PASS",
                            "BEE:VTD:DUAL:TE_PASS", "BEE:VTD:DUAL:DENY_ALL_PASS", "BEE:VTD:DUAL:PUBLISHED_PASS", "BEE:VTD:DUAL:SELECTED_PASS", "BEE:VTD:DUAL:OVERLAP_LOAD_PASS", "BEE:VTD:DUAL:OVERLAP_STORE_PASS", "BEE:VTD:DUAL:BUSY_REVOKE_REFUSED", "BEE:VTD:DUAL:PEER_DENIAL_PASS", "BEE:VTD:DUAL:INDEPENDENT_REVOKE_PASS", "BEE:VTD:DUAL:REUSE_SCRUB_PASS", "BEE:VTD:DUAL:REASSIGN_PASS", "BEE:VTD:DUAL:REUSE_REVOKE_PASS", "BEE:VTD:DUAL:UNPUBLISHED_PASS", "BEE:QI:ENABLE_PASS", "BEE:QI:COMPLETION_PASS", "BEE:IR:DENY_ALL_PASS", "BEE:MSI:STAGE_PASS", "BEE:IR:PUBLICATION_PASS", "BEE:IR:REVOCATION_PASS", "BEE:VTD:DUAL:COMPLETE"])
            forbidden.append("BEE:VTD:DUAL:REJECT")
            ids = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith("BEE:PCI:BDF_ID=")]
            if len(ids)!=7 or ids.count(0x0400123411e8)!=1 or ids.count(0x0500123411e8)!=1:
                sys.exit(f"{name}: dual identity evidence missing")
            values = {k: [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith(f"BEE:VTD:DUAL:CONTROL_{k}=")] for k in ("SID","BAR","BYTES")}
            if values["SID"]!=[0x20,0x28] or values["BYTES"]!=[64,64] or len(values["BAR"])!=2 or len(set(values["BAR"]))!=2 or any(p&0xfffff or not 0xc0000000<=p<=0xfeb00000 for p in values["BAR"]):
                sys.exit(f"{name}: dual positive-control evidence invalid: {values}")
            for d in ("WRITE","READ"):
                sids = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith(f"BEE:VTD:DUAL:{d}_DENIED_SID=")]
                if sids!=[0x20,0x28]:
                    sys.exit(f"{name}: wrong {d} denial SID evidence: {sids}")
            iovas = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith("BEE:VTD:DUAL:DENIED_IOVA=")]
            if iovas!=[0x400000]*4:
                sys.exit(f"{name}: wrong denial IOVAs: {iovas}")
            selected = {k: [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith(f"BEE:VTD:DUAL:SELECTED_{k}=")] for k in ("SID","PA","IOVA","BYTES")}
            if selected["SID"]!=[0x20,0x28] or selected["IOVA"]!=[0x400000]*2 or selected["BYTES"]!=[64]*2 or len(selected["PA"])!=2 or len(set(selected["PA"]))!=2 or any(p&4095 or not 0x100000<=p<0x200000 for p in selected["PA"]):
                sys.exit(f"{name}: invalid dual selected evidence: {selected}")
            for d in ("WRITE","READ"):
                sids = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith(f"BEE:VTD:DUAL:PEER_{d}_SID=")]
                if sids!=[0x20,0x28]:
                    sys.exit(f"{name}: wrong peer-denial SID: {sids}")
            peer = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith("BEE:VTD:DUAL:PEER_DENIED_IOVA=")]
            if peer!=[selected["PA"][1]]*2+[selected["PA"][0]]*2:
                sys.exit(f"{name}: wrong peer-denial IOVA: {peer}")
            for d in ("WRITE","READ"):
                revoked = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith(f"BEE:VTD:DUAL:REVOKED_{d}_SID=")]
                if revoked!=[0x20,0x28]:
                    sys.exit(f"{name}: wrong revoked SID: {revoked}")
            rev_iovas = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith("BEE:VTD:DUAL:REVOKED_IOVA=")]
            rev_masks = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith("BEE:VTD:DUAL:REVOKED_MASK=")]
            reused = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith("BEE:VTD:DUAL:REASSIGNED_PA=")]
            if reused != selected["PA"][:1]:
                sys.exit(f"{name}: reassignment changed the pinned page: {reused}")
            for d in ("WRITE","READ"):
                denied = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith(f"BEE:VTD:DUAL:REUSE_{d}_DENIED=")]
                if denied != [0x400000]:
                    sys.exit(f"{name}: reassigned IOVA still accessible: {denied}")
            survivor = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith("BEE:VTD:DUAL:PEER_SURVIVOR_SID=")]
            if rev_iovas!=[0x400000]*4 or rev_masks!=[2,2,0,0] or survivor!=[0x28]:
                sys.exit(f"{name}: independent revocation evidence invalid")
            drain = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith("BEE:VTD:DRAIN_REQUESTS=")]
            cap = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith("BEE:VTD:CAP=")]
            if len(drain)!=1 or len(cap)!=1 or drain[0] != (((cap[0]>>55)&1)|(((cap[0]>>54)&1)<<1)):
                sys.exit(f"{name}: invalid dual drain witness")
        else:
            markers.append("BEE:VTD:DUAL:REJECT")
            forbidden.extend(["BEE:VTD:DUAL:IDENTITY_PASS", "BEE:PCI:BME:PASS",
                              "BEE:VTD:INVALIDATE:PASS", "BEE:VTD:DUAL:CONTROL_PASS", "BEE:VTD:DUAL:TE_PASS", "BEE:VTD:DUAL:DENY_ALL_PASS", "BEE:VTD:DUAL:COMPLETE"])
        if any(m in log for m in forbidden) or r.returncode != expected or any(log.splitlines().count(m)!=1 for m in markers) or [log.index(m) for m in markers]!=sorted(log.index(m) for m in markers):
            sys.exit(f"{name}: dual fixture contract failed, exit={r.returncode}")
        print(f"{name}: PASS (exit {r.returncode})")
        return
    if "BEE:VTD:DUAL:" in log:
        sys.exit(f"{name}: unexpected dual fixture")
    if name == "bee-bad-mmap":
        markers.append("BEE:MMAP:REJECT")
        if any(m in log for m in ("BEE:MMAP:PASS","BEE:DMAR:ABSENT","BEE:DMAR:INVENTORY:PASS","BEE:VTD:CAPS:PASS","BEE:VTD:ROOT:PASS","BEE:DMA:ASSIGNMENT:DISABLED","BEE:FRAMES:PASS","BEE:IRQ:PASS","BEE:IPC:SCHED:PASS","BEE:RING3:PASS","BEE:DOMAINS:PASS","BEE:LIFECYCLE:PASS","BEE:PREEMPT:PASS","BEE:FXCAP:PASS","BEE:ACPI:MADT:PASS","BEE:SMP:CPU_LOCAL:PASS","BEE:SMP:WORK_IPC:PASS","BEE:SMP:SCHED:PASS","BEE:SMP:FRAMES:PASS","BEE:SMP:SHOOTDOWN:PASS","BEE:SMP:REVOKE_REUSE:PASS","BEE:SMP:REVOKE_TIMEOUT:PASS","BEE:BOOT:PASS")):
            sys.exit(f"{name}: malformed map accepted")
    elif wrong_fixture:
        markers.extend(["BEE:MMAP:PASS", "BEE:VTD:FIXTURE:FLAG", "BEE:DMAR:INVENTORY:PASS",
                        "BEE:VTD:ROOT:PASS", "BEE:PCI:TOPOLOGY:PASS",
                        "BEE:DMAR:PATH_AUDIT:PASS", "BEE:VTD:FIXTURE:REJECT"])
        if any(m in log for m in ("BEE:VTD:FIXTURE:IDENTITY_PASS", "BEE:PCI:BME:PASS",
                                  "BEE:VTD:INVALIDATE:PASS", "BEE:VTD:TE:PASS", "BEE:BOOT:PASS")):
            sys.exit(f"{name}: wrong fixture advanced")
    elif fixture:
        markers.extend(["BEE:MMAP:PASS", "BEE:VTD:FIXTURE:FLAG", "BEE:DMAR:INVENTORY:PASS",
                        "BEE:VTD:CAPS:PASS", "BEE:VTD:ROOT:PASS", "BEE:PCI:TOPOLOGY:PASS",
                        "BEE:DMAR:PATH_AUDIT:PASS", "BEE:VTD:FIXTURE:IDENTITY_PASS",
                        "BEE:PCI:BME:PASS", "BEE:PCI:BME_RECHECK:PASS", "BEE:EDU:CONTROL:PASS",
                        "BEE:VTD:INVALIDATE:PASS", "BEE:VTD:FIXTURE:TE_PASS",
                        "BEE:EDU:WRITE_DENIED", "BEE:EDU:READ_DENIED", "BEE:EDU:DENIAL:PASS", "BEE:EDU:SELECTIVE_DENIALS:PASS", "BEE:EDU:REVOKE_PRIME:PASS",
                        "BEE:EDU:REVOKED_IOVA:PASS", "BEE:EDU:RIGHTS_WARM_WRITE_INTEGRITY:PASS", "BEE:EDU:READ_ONLY_WRITE_DENIED",
                        "BEE:EDU:READ_ONLY_LOAD_PASS", "BEE:EDU:WRITE_ONLY_STORE_PASS",
                        "BEE:EDU:WRITE_ONLY_READ_DENIED", "BEE:EDU:RIGHTS_MATRIX:PASS", "BEE:EDU:SELECTIVE:PASS",
                        "BEE:VTD:FIXTURE:COMPLETE"])
        forbidden = ("BEE:VTD:FIXTURE:REJECT", "BEE:EDU:CONTROL:REJECT", "BEE:EDU:DENIAL:REJECT", "BEE:EDU:SELECTIVE:REJECT", "BEE:DMAR:DECLARED_COVERAGE:PASS",
                     "BEE:DMAR:DECLARED_COVERAGE:REJECT", "BEE:VTD:TE:PASS",
                     "BEE:VTD:TE:REJECT", "BEE:VTD:INVALIDATE:REJECT",
                     "BEE:DMA:ASSIGNMENT:DISABLED", "BEE:FRAMES:PASS", "BEE:IRQ:PASS",
                     "BEE:RING3:PASS", "BEE:BOOT:PASS")
        if any(m in log for m in forbidden):
            sys.exit(f"{name}: isolated TE fixture escaped its contract")
    elif iommu:
        # QEMU emits explicit PCI scopes, not INCLUDE_PCI_ALL. Prove the
        # strict coverage gate stops execution after the full PCI checks.
        markers.extend(["BEE:MMAP:PASS", * (["BEE:VTD:FIXTURE:FLAG"] if fixture else []), "BEE:DMAR:INVENTORY:PASS",
                        "BEE:VTD:CAPS:PASS", "BEE:VTD:ROOT:PASS",
                        "BEE:PCI:INVENTORY:PASS", "BEE:PCI:TOPOLOGY:PASS",
                        * (["BEE:VTD:FIXTURE:IDENTITY_PASS"] if fixture else []),
                        "BEE:PCI:BME:PASS", "BEE:PCI:BME_RECHECK:PASS",
                        "BEE:VTD:INVALIDATE:PASS", "BEE:DMAR:DECLARED_COVERAGE:REJECT"])
        forbidden = ("BEE:MMAP:REJECT", "BEE:DMAR:ABSENT", "BEE:DMAR:REJECT",
                     "BEE:VTD:REJECT", "BEE:VTD:ROOT:REJECT", "BEE:PCI:REJECT",
                     "BEE:PCI:BME:REJECT", "BEE:PCI:BME_RECHECK:REJECT", "BEE:VTD:INVALIDATE:REJECT",
                     "BEE:DMAR:DECLARED_COVERAGE:PASS", "BEE:DMAR:COVERAGE:UNPROVEN",
                     "BEE:VTD:TE:PASS", "BEE:VTD:FIXTURE:REJECT", "BEE:DMA:ASSIGNMENT:DISABLED",
                     "BEE:FRAMES:PASS", "BEE:IRQ:PASS", "BEE:IPC:SCHED:PASS",
                     "BEE:RING3:PASS", "BEE:DOMAINS:PASS", "BEE:LIFECYCLE:PASS",
                     "BEE:PREEMPT:PASS", "BEE:FXCAP:PASS", "BEE:BOOT:PASS")
        if any(m in log for m in forbidden):
            sys.exit(f"{name}: coverage refusal did not stop safely")
    else:
        markers.extend(["BEE:MMAP:PASS",
                        "BEE:DMAR:ABSENT",
                        "BEE:DMA:ASSIGNMENT:DISABLED","BEE:FRAMES:PASS","BEE:IRQ:PASS","BEE:IPC:SCHED:PASS","BEE:RING3:PASS","BEE:DOMAINS:PASS","BEE:LIFECYCLE:PASS","BEE:PREEMPT:PASS","BEE:FXCAP:PASS"])
        if any(m in log for m in ("BEE:VTD:REJECT", "BEE:VTD:ROOT:REJECT", "BEE:PCI:REJECT", "BEE:PCI:BME:REJECT", "BEE:PCI:BME_RECHECK:REJECT", "BEE:DMAR:DECLARED_COVERAGE:REJECT")) or (not iommu and any(m in log for m in ("BEE:VTD:CAPS:PASS", "BEE:VTD:ROOT:PASS"))):
            sys.exit(f"{name}: unexpected VT-d capability result")
        if any(m in log for m in ("BEE:DMAR:REJECT",
                "BEE:DMAR:ABSENT" if iommu else "BEE:DMAR:INVENTORY:PASS")):
            sys.exit(f"{name}: unexpected DMAR inventory result")
        if "BEE:MMAP:REJECT" in log:
            sys.exit(f"{name}: unexpected memory-map rejection")
        if name in ("bee-smp2", "bee-smp4", "bee-smp-timeout"):
            markers.extend(["BEE:ACPI:MADT:PASS","BEE:SMP:CPU_LOCAL:PASS","BEE:SMP:WORK_IPC:PASS","BEE:SMP:SCHED:PASS","BEE:SMP:FRAMES:PASS"])
            if name == "bee-smp-timeout":
                markers.append("BEE:SMP:REVOKE_TIMEOUT:PASS")
                if any(m in log for m in ("BEE:SMP:SHOOTDOWN:PASS","BEE:SMP:REVOKE_REUSE:PASS")):
                    sys.exit(f"{name}: unsafe completion after timeout")
            else:
                markers.extend(["BEE:SMP:SHOOTDOWN:PASS","BEE:SMP:REVOKE_REUSE:PASS"])
                if "BEE:SMP:REVOKE_TIMEOUT:PASS" in log:
                    sys.exit(f"{name}: unexpected timeout")
        elif any(m in log for m in ("BEE:ACPI:MADT:PASS","BEE:SMP:CPU_LOCAL:PASS","BEE:SMP:WORK_IPC:PASS","BEE:SMP:SCHED:PASS","BEE:SMP:FRAMES:PASS","BEE:SMP:SHOOTDOWN:PASS","BEE:SMP:REVOKE_REUSE:PASS","BEE:SMP:REVOKE_TIMEOUT:PASS")):
            sys.exit(f"{name}: unexpected SMP witness")
        if expected == 33:
            markers.append("BEE:BOOT:PASS")
        elif "BEE:BOOT:PASS" in log:
            sys.exit(f"{name}: forbidden access unexpectedly returned")
    if name != "bee-vtd-lab" and "BEE:EDU:" in log:
        sys.exit(f"{name}: unexpected EDU experiment")
    if name == "bee-vtd-lab":
        sizes = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith("BEE:EDU:CONTROL_BYTES=")]
        bars = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith("BEE:EDU:BAR=")]
        if sizes != [64] or len(bars)!=1 or not 0xc0000000 <= bars[0] <= 0xfeb00000 or bars[0]&0xfffff:
            sys.exit(f"{name}: invalid EDU control evidence")
        pages = []
        for direction in ("WRITE", "READ"):
            pa = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith(f"BEE:EDU:{direction}_FAULT_PA=")]
            sid = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith(f"BEE:EDU:{direction}_FAULT_SID=")]
            if len(pa)!=1 or not 0x100000 <= pa[0] < 0x200000 or pa[0]&4095 or sid!=[0x20]:
                sys.exit(f"{name}: invalid {direction} denial evidence")
            pages.extend(pa)
        if pages[0]==pages[1]:
            sys.exit(f"{name}: denial canaries overlap")
        evidence = {k: [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith(f"BEE:EDU:SELECTIVE_{k}=")] for k in ("IOVA","PA","BYTES")}
        if evidence != {"IOVA":[0x400000],"PA":[pages[0]],"BYTES":[64]}:
            sys.exit(f"{name}: invalid selective mapping evidence: {evidence}")
        probes = [[int(l.split("=")[1],16) for l in log.splitlines() if l.startswith(f"BEE:EDU:SELECTIVE_{d}_DENIED=")] for d in ("WRITE","READ")]
        if probes[0]!=probes[1] or len(probes[0])!=7 or len(set(probes[0]))!=7 or probes[0][:2]!=[0x3ff000,0x401000] or any(p&4095 or not 0x100000<=p<0x200000 or p in pages for p in probes[0][2:]):
            sys.exit(f"{name}: invalid selective denial evidence: {probes}")
        for direction in ("WRITE","READ"):
            revoked = [int(l.split("=")[1],16) for l in log.splitlines() if l.startswith(f"BEE:EDU:REVOKED_{direction}_IOVA=")]
            if revoked != [0x400000]:
                sys.exit(f"{name}: invalid revoked {direction} IOVA evidence: {revoked}")
    if not fixture and "BEE:VTD:FIXTURE:" in log:
        sys.exit(f"{name}: ordinary image exposed fixture flag")
    if iommu and not wrong_fixture:
        drain = [int(l.split("=")[1], 16) for l in log.splitlines() if l.startswith("BEE:VTD:DRAIN_REQUESTS=")]
        cap = [int(l.split("=")[1], 16) for l in log.splitlines() if l.startswith("BEE:VTD:CAP=")]
        if len(drain)!=1 or len(cap)!=1 or drain[0] != (((cap[0]>>55)&1)|(((cap[0]>>54)&1)<<1)):
            sys.exit(f"{name}: invalid drain request witness")
        for prefix in ("BEE:PCI:BUSES=", "BEE:PCI:DOWNSTREAM="):
            values = [int(l.split("=")[1], 16) for l in log.splitlines() if l.startswith(prefix)]
            if len(values) != 1 or (name == "bee-dmar-bridge" and values[0] < (2 if "BUSES" in prefix else 1)):
                sys.exit(f"{name}: missing real downstream topology: {prefix}")
        if sum(log.splitlines().count(m) for m in ("BEE:DMAR:PATH_AUDIT:PASS", "BEE:DMAR:PATH_AUDIT:UNSUPPORTED")) != 1:
            sys.exit(f"{name}: missing scope audit result")
    if (r.returncode != expected or any(log.splitlines().count(m) != 1 for m in markers)
            or any(m in log for m in ("BEE:FAIL", "BEE:PANIC"))):
        sys.exit(f"{name}: failed, exit={r.returncode}, expected={expected}")
    if [log.index(m) for m in markers] != sorted(log.index(m) for m in markers):
        sys.exit(f"{name}: out-of-order boot markers")
    print(f"{name}: PASS (exit {r.returncode})")

if __name__ == "__main__":
    for case in CASES:
        run_case(*case)
    print("Guest W^X, frame ownership, scrubbing and malformed-map rejection: PASS")
