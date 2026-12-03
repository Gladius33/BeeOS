#!/usr/bin/env python3
"""Boot the exact removable-media image using OVMF, with no host disks or network."""
import hashlib
import json
import os
import re
import selectors
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

OUT = Path("build/g05b-uefi")
IMAGE = OUT / "bee-g05b.img"
VARIANTS = ("procedural", "object", "functional", "data-oriented",
            "subject-oriented", "actor-message", "event-driven")
MARKERS = ["BEE:G05B:UEFI:BEGIN", *("BEE:G05B:VARIANT:"+v+":PASS" for v in VARIANTS),
           "BEE:G05B:UEFI:PASS"]
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def clean(raw):
    return re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", raw).decode("ascii", "replace")
def main():
    before = digest(IMAGE)
    with tempfile.TemporaryDirectory() as td:
        varsfile = Path(td)/"vars.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", varsfile)
        cmd = ["qemu-system-x86_64", "-machine", "q35,accel=tcg", "-m", "128M",
               "-display", "none", "-serial", "stdio", "-monitor", "none",
               "-nic", "none", "-no-reboot",
               "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
               "-drive", f"if=pflash,format=raw,file={varsfile}",
               "-device", "qemu-xhci", "-drive", f"if=none,id=stick,format=raw,readonly=on,file={IMAGE}",
               "-device", "usb-storage,drive=stick,bootindex=1"]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        raw = bytearray()
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout, selectors.EVENT_READ)
                deadline = time.monotonic()+90
                while time.monotonic()<deadline and len(raw)<2_000_000:
                    if not sel.select(timeout=0.25):
                        if p.poll() is not None: break
                        continue
                    chunk = os.read(p.stdout.fileno(), 8192)
                    if not chunk: break
                    raw.extend(chunk)
                    if MARKERS[-1] in clean(bytes(raw)): break
        finally:
            if p.poll() is None: p.terminate()
            try: p.wait(timeout=5)
            except subprocess.TimeoutExpired: p.kill(); p.wait()
    (OUT/"qemu-serial.log").write_bytes(raw)
    log = clean(bytes(raw))
    seen = [log.find(m) for m in MARKERS]
    passed = all(i>=0 for i in seen) and seen==sorted(seen) and "BEE:G05B:UEFI:FAIL" not in log and digest(IMAGE)==before
    # QEMU provides TSC. Require each sample exactly once and in rotated order.
    ticks = re.findall(r"BEE:G05B:TSC:SAMPLE:([0-9]+):([a-z-]+):([0-9]+)", log)
    expected_ticks = [(str(i), VARIANTS[(j+i)%len(VARIANTS)])
                      for i in range(9) for j in range(len(VARIANTS))]
    tsc_pass = ([(i,v) for i,v,_ in ticks] == expected_ticks
                and all(int(t)>0 for _,_,t in ticks)
                and log.count("BEE:G05B:TSC:BEGIN:128:9")==1
                and log.count("BEE:G05B:TSC:PASS")==1
                and log.find("BEE:G05B:TSC:BEGIN:128:9") < log.find("BEE:G05B:TSC:SAMPLE:")
                and log.find("BEE:G05B:TSC:PASS") < log.find(MARKERS[-1]))
    passed = passed and tsc_pass
    (OUT/"tsc-samples.csv").write_text("sample,variant,tsc_ticks\n" +
        "".join(f"{i},{v},{t}\n" for i,v,t in ticks), encoding="utf-8")
    (OUT/"qemu-audit.json").write_text(json.dumps({
        "environment":"qemu-ovmf-tcg", "image_sha256":before,
        "source_revision":(OUT/"SOURCE_REVISION").read_text().strip(),
        "expected_markers":MARKERS, "observed_offsets":seen,
        "passed":passed, "tsc_sample_count":len(ticks), "tsc_pass":tsc_pass, "limitations":"UEFI application equivalence only; no Bee kernel, physical boot, physical timing, or hardware isolation proof; TCG TSC samples are not physical CPU cycles."
    },indent=2)+"\n")
    if not passed: raise SystemExit("G05B:UEFI:QEMU:FAIL")
    print("G05B:UEFI:QEMU:PASS")
if __name__=="__main__": main()
