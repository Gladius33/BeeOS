"""Require real guest protection checks and precise page fault witnesses."""
import subprocess
import sys

CASES = [("bee", 33), ("bee-ro", 67), ("bee-nx", 69),
         ("bee-null", 71), ("bee-rodata", 73), ("bee-bad-mmap", 35),
         ("bee-smp2", 33), ("bee-smp4", 33)]

def run_case(name, expected):
    cpus = {"bee-smp2": "2", "bee-smp4": "4"}.get(name, "1")
    cmd = ["qemu-system-x86_64", "-machine", "pc,accel=tcg", "-cpu", "qemu64,+nx",
           "-m", "128M", "-smp", cpus, "-display", "none", "-monitor", "none",
           "-serial", "stdio", "-no-reboot", "-no-shutdown", "-nic", "none",
           "-device", "isa-debug-exit,iobase=0xf4,iosize=4", "-kernel",
           f"build/{name}.bin"]
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=30, check=False)
    except subprocess.TimeoutExpired as exc:
        print((exc.stdout or b"").decode(errors="replace"))
        sys.exit(f"{name}: guest timed out")
    log = r.stdout.decode(errors="replace")
    print(f"=== {name} ===\n{log}")
    markers = ["BEE:RUST64", "BEE:CAPS:PASS", "BEE:WX:PASS"]
    if name == "bee-bad-mmap":
        markers.append("BEE:MMAP:REJECT")
        if any(m in log for m in ("BEE:MMAP:PASS","BEE:FRAMES:PASS","BEE:IRQ:PASS","BEE:IPC:SCHED:PASS","BEE:RING3:PASS","BEE:DOMAINS:PASS","BEE:LIFECYCLE:PASS","BEE:PREEMPT:PASS","BEE:FXCAP:PASS","BEE:ACPI:MADT:PASS","BEE:SMP:CPU_LOCAL:PASS","BEE:SMP:WORK_IPC:PASS","BEE:SMP:FRAMES:PASS","BEE:SMP:SHOOTDOWN:PASS","BEE:BOOT:PASS")):
            sys.exit(f"{name}: malformed map accepted")
    else:
        markers.extend(["BEE:MMAP:PASS","BEE:FRAMES:PASS","BEE:IRQ:PASS","BEE:IPC:SCHED:PASS","BEE:RING3:PASS","BEE:DOMAINS:PASS","BEE:LIFECYCLE:PASS","BEE:PREEMPT:PASS","BEE:FXCAP:PASS"])
        if "BEE:MMAP:REJECT" in log:
            sys.exit(f"{name}: unexpected memory-map rejection")
        if name in ("bee-smp2", "bee-smp4"):
            markers.extend(["BEE:ACPI:MADT:PASS","BEE:SMP:CPU_LOCAL:PASS","BEE:SMP:WORK_IPC:PASS","BEE:SMP:FRAMES:PASS","BEE:SMP:SHOOTDOWN:PASS"])
        elif any(m in log for m in ("BEE:ACPI:MADT:PASS","BEE:SMP:CPU_LOCAL:PASS","BEE:SMP:WORK_IPC:PASS","BEE:SMP:FRAMES:PASS","BEE:SMP:SHOOTDOWN:PASS")):
            sys.exit(f"{name}: unexpected SMP witness")
        if expected == 33:
            markers.append("BEE:BOOT:PASS")
        elif "BEE:BOOT:PASS" in log:
            sys.exit(f"{name}: forbidden access unexpectedly returned")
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
