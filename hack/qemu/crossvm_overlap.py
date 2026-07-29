#!/usr/bin/env python3
"""Cross-VM overlapped produce/consume over shared emulated CXL Device-DAX,
driven entirely over the QEMU serial console (no ssh). Boots two guests whose
CXL Type-3 devices alias one shared host-file region, sets up /dev/dax in each,
and runs n overlapped trials: consumer in VM2 waits, producer in VM1 streams a
64 MiB stream through a 16 MiB pool (forcing overlap), both verify the
end-to-end checksum. Reports pass/fail counts and producer throughput.

This is the statistical cross-VM (E2/E3) experiment. AVX is masked in the guest
CPU model (a nested-virt artifact); the transport is byte-wise scalar so this
does not change the fold/containment path.

Usage: crossvm_overlap.py --n 30 [--probe]
"""
import argparse, os, socket, subprocess, sys, time, re

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
IMG = os.path.join(REPO, "target/qemu/image")
# The shared plane backing both guests' RAM and the shared CXL window. With
# CXL_PLANE_PATH pointing at a Device-DAX character device (e.g. /dev/dax0.0),
# the emulated CXL device is backed by kernel-pinned device memory instead of
# a pageable host file.
PLANE = os.environ.get("CXL_PLANE_PATH") or os.path.join(
    REPO, "target/qemu/cxl/cxl_plane.raw")
KERNEL = os.path.join(IMG, "vmlinuz")
INITRD = os.path.join(IMG, "initrd.img")
VM_RAM = 2 * 1024**3
CXL_SHARED = 1 * 1024**3
CXL_SHARED_OFF = 2 * VM_RAM
# Mask the whole AVX family so glibc's vectorized paths do not fault under nested KVM.
AVX_MASK = "host,-avx,-avx2,-avx512f,-f16c,-fma"

def qemu_cmd(idx, sockpath):
    disk = os.path.join(IMG, f"guest{idx}.qcow2")
    ram_off = 0 if idx == 1 else VM_RAM
    maxmem = (2 * VM_RAM + CXL_SHARED + (1 << 30) - 1) // (1 << 30) + 2
    return [
        "qemu-system-x86_64",
        "-machine", "q35,cxl=on,memory-backend=ram0,accel=kvm",
        "-cpu", AVX_MASK, "-smp", "4",
        "-m", f"{VM_RAM // (1024**2)}M,slots=8,maxmem={maxmem}G",
        "-object", f"memory-backend-file,id=ram0,mem-path={PLANE},offset={ram_off},size={VM_RAM},share=on",
        "-object", f"memory-backend-file,id=cxlmem,mem-path={PLANE},offset={CXL_SHARED_OFF},size={CXL_SHARED},share=on",
        "-device", "pxb-cxl,id=cxl.0,bus=pcie.0,bus_nr=52",
        "-device", "cxl-rp,id=rp0,bus=cxl.0,chassis=0,port=0,slot=0",
        "-device", "cxl-type3,bus=rp0,volatile-memdev=cxlmem,id=cxl0",
        "-M", f"cxl-fmw.0.targets.0=cxl.0,cxl-fmw.0.size={CXL_SHARED}",
        "-kernel", KERNEL, "-initrd", INITRD,
        "-append", "root=/dev/vda rw console=ttyS0,115200",
        "-drive", f"file={disk},if=none,id=hd0,format=qcow2,snapshot=on",
        "-device", "virtio-blk-pci,drive=hd0,bus=pcie.0",
        "-chardev", f"socket,id=char0,path={sockpath},server=on,wait=off",
        "-serial", "chardev:char0",
        "-display", "none", "-no-reboot",
    ]

class VM:
    def __init__(self, idx):
        self.idx = idx
        self.sockpath = f"/tmp/cxlvm{idx}.sock"
        for p in (self.sockpath,):
            try: os.unlink(p)
            except FileNotFoundError: pass
        self.log = open(f"/tmp/cxlvm{idx}.serial.log", "wb")
        self.proc = subprocess.Popen(qemu_cmd(idx, self.sockpath),
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.sock = None
        self.buf = b""

    def connect(self, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if os.path.exists(self.sockpath):
                try:
                    self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    self.sock.connect(self.sockpath)
                    self.sock.setblocking(False)
                    return True
                except OSError:
                    time.sleep(0.3)
            else:
                time.sleep(0.3)
        return False

    def expect(self, pattern, timeout):
        rx = re.compile(pattern.encode())
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data = self.sock.recv(65536)
                if data:
                    self.buf += data
                    self.log.write(data); self.log.flush()
            except (BlockingIOError, OSError):
                time.sleep(0.1)
            m = rx.search(self.buf)
            if m:
                self.buf = self.buf[m.end():]
                return True
            time.sleep(0.05)
        return False

    def send(self, line):
        self.sock.sendall((line + "\n").encode())

    def run(self, cmd, marker_timeout, want=r"OK_(\d+)"):
        # run a command and wait for "OK_<rc>"; returns rc int or None on timeout
        tag = "ZZ"
        self.send(f"{cmd}; echo OK_$?_{tag}")
        if self.expect(rf"OK_(\d+)_{tag}", marker_timeout):
            # rc captured in the last match group; re-extract from tail is lossy, so parse separately
            return True
        return False

    def run_rc(self, cmd, timeout):
        self.send(f"{cmd}; echo RC=$?=END")
        if self.expect(r"RC=(\d+)=END", timeout):
            # the matched text was consumed; we need the number. Re-run capture:
            return True
        return False

    def close(self):
        try: self.proc.terminate()
        except Exception: pass
        try:
            self.proc.wait(timeout=5)
        except Exception:
            try: self.proc.kill()
            except Exception: pass

def login(vm, timeout=150):
    if not vm.expect(r"login:", timeout):
        return False
    vm.send("root")
    if not vm.expect(r"[Pp]assword:", 30):
        return False
    vm.send("cxl")
    return vm.expect(r"[#\$] ", 30)

def get_dax(vm, timeout=120):
    # run the setup script that creates /dev/dax, capture the READY line
    vm.send("bash /root/guest-setup.sh 2>&1; echo SETUP_DONE")
    if not vm.expect(r"SETUP_DONE", timeout):
        return None
    # the READY: /dev/daxN.N line was logged; grep the serial log
    vm.log.flush()
    with open(vm.log.name, "rb") as f:
        text = f.read().decode(errors="replace")
    m = None
    for mm in re.finditer(r"READY: (/dev/dax\d+\.\d+)", text):
        m = mm
    if m:
        return m.group(1)
    # fall back: query daxctl directly
    return None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--probe", action="store_true")
    ap.add_argument("--deadline", type=int, default=1500)  # overall hard cap (s)
    args = ap.parse_args()
    t0 = time.time()

    vm1 = VM(1); vm2 = VM(2)
    vms = [vm1, vm2]
    ok = {"boot": False, "dax": False}
    results = []
    try:
        for vm in vms:
            if not vm.connect(60):
                print(f"FAIL: vm{vm.idx} serial socket never appeared"); return 2
        for vm in vms:
            if not login(vm):
                print(f"FAIL: vm{vm.idx} login timed out (see /tmp/cxlvm{vm.idx}.serial.log)"); return 3
        ok["boot"] = True
        print("BOOT+LOGIN ok for both VMs")
        dax = {}
        for vm in vms:
            d = get_dax(vm)
            if not d:
                print(f"FAIL: vm{vm.idx} produced no /dev/dax"); return 4
            dax[vm.idx] = d
            print(f"vm{vm.idx} dax = {d}")
        ok["dax"] = True
        # make a 64 MiB input in VM1
        vm1.send("head -c 67108864 /dev/urandom > /root/in.bin; echo MK_$?_END")
        if not vm1.expect(r"MK_(\d+)_END", 60):
            print("FAIL: vm1 could not create input"); return 5
        if args.probe:
            print("PROBE ok: both VMs booted, logged in, dax created, input staged.")
            return 0

        RUN = "/usr/local/bin/cxl-guest-runner"
        for i in range(args.n):
            if time.time() - t0 > args.deadline:
                print(f"DEADLINE hit after {i} trials"); break
            # consumer in VM2 (background), then producer in VM1 (foreground)
            vm2.send(f"({RUN} consume --path {dax[2]} --size 16M >/root/c.out 2>&1; echo C_$?_END > /root/c.rc) &")
            time.sleep(0.3)
            t_a = time.time()
            vm1.send(f"{RUN} produce --path {dax[1]} --input /root/in.bin --size 16M >/root/p.out 2>&1; echo P_$?_END")
            got_p = vm1.expect(r"P_(\d+)_END", 60)
            t_b = time.time()
            # wait for consumer rc
            vm2.send("for k in $(seq 1 200); do [ -f /root/c.rc ] && break; sleep 0.05; done; cat /root/c.rc 2>/dev/null; echo CR_END")
            got_c = vm2.expect(r"C_(\d+)_END", 30)
            vm2.expect(r"CR_END", 5)
            # read rc values from logs
            def tail_rc(vm, pat):
                vm.log.flush()
                with open(vm.log.name, "rb") as f:
                    t = f.read().decode(errors="replace")
                ms = list(re.finditer(pat, t))
                return int(ms[-1].group(1)) if ms else None
            prc = tail_rc(vm1, r"P_(\d+)_END")
            crc = tail_rc(vm2, r"C_(\d+)_END")
            secs = t_b - t_a
            mibps = (64.0 / secs) if secs > 0 else 0.0
            passed = (got_p and got_c and prc == 0 and crc == 0)
            results.append((i, passed, prc, crc, round(secs, 4), round(mibps, 1)))
            print(f"trial {i}: pass={passed} prc={prc} crc={crc} secs={secs:.3f} {mibps:.1f}MiB/s")
            # reset consumer output files
            vm2.send("rm -f /root/c.rc /root/c.out; echo RS_END"); vm2.expect(r"RS_END", 10)
    finally:
        npass = sum(1 for r in results if r[1])
        print(f"SUMMARY boot={ok['boot']} dax={ok['dax']} trials={len(results)} pass={npass}")
        # write csv
        out = os.path.join(REPO, "target/experiments/raw/validate_v15_crossvm_overlap.csv")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "w") as f:
            f.write("trial,pass,produce_rc,consume_rc,seconds,mibps\n")
            for r in results:
                f.write(",".join(str(x) for x in r) + "\n")
        print(f"CSV -> {out}")
        for vm in vms:
            vm.close()
    return 0

if __name__ == "__main__":
    sys.exit(main())
