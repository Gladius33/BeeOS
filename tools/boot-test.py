"""Require actual guest Rust markers and QEMU debug-exit success."""
import subprocess
import sys

cmd = ["qemu-system-x86_64", "-machine", "pc,accel=tcg", "-cpu", "qemu64",
       "-m", "128M", "-smp", "1", "-display", "none", "-monitor", "none",
       "-serial", "stdio", "-no-reboot", "-no-shutdown", "-nic", "none",
       "-device", "isa-debug-exit,iobase=0xf4,iosize=4", "-kernel", "build/bee.bin"]
try:
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=30, check=False)
except subprocess.TimeoutExpired as exc:
    print((exc.stdout or b"").decode(errors="replace"))
    sys.exit("guest timed out")
log = r.stdout.decode(errors="replace")
print(log)
markers = ["BEE:RUST64", "BEE:CAPS:PASS", "BEE:BOOT:PASS"]
if r.returncode != 33 or any(m not in log.splitlines() for m in markers) or any(m in log for m in ("BEE:FAIL", "BEE:PANIC")):
    sys.exit(f"boot failed, exit={r.returncode}")
if [log.index(m) for m in markers] != sorted(log.index(m) for m in markers):
    sys.exit("out-of-order boot markers")
print("Guest Rust boot: PASS")
