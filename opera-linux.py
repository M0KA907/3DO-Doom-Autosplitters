"""Start native RetroArch and publish read-only Opera samples for Wine LiveSplit."""
import argparse
import fcntl
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import time

# Wire order matches the ASL ranges. Only individual levels use the last field.
FIELDS = ((0x742EC, 16), (0x741FC, 4), (0x8A880, 112),
          (0xDFED4, 48), (0x9E98C, 4), (0x8DD78, 16))
SIGNATURE = bytes.fromhex("02 10 A0 E3 FC 00 1F E5 00 10 80 E5 0E F0 A0 E1")
POINTER = struct.pack("<I", 0x8A8CC)
MB = 1024 * 1024


def check_udp(proc):
    # /proc/PID/net covers the whole network namespace. Match only the child's
    # open sockets so other programs (including LiveSplit) cannot trip the guard.
    listeners = {}
    for protocol in ("udp", "udp6"):
        rows = (proc / "net" / protocol).read_text().splitlines()
        if not rows or "inode" not in rows[0]:
            raise RuntimeError(f"Cannot verify {protocol} socket ownership")
        for row in rows[1:]:
            fields = row.split()
            if len(fields) < 10:
                raise RuntimeError(f"Invalid {protocol} socket table")
            if fields[3] == "07":  # unconnected UDP, including wildcard binds
                _, port = fields[1].split(":")
                listeners[f"socket:[{fields[9]}]"] = int(port, 16)
    for fd in (proc / "fd").iterdir():
        try:
            port = listeners.get(os.readlink(fd))
        except FileNotFoundError:
            continue  # file closed during enumeration
        if port is not None:
            raise RuntimeError(f"RetroArch has a UDP listener on port {port}")


def find_ram(proc, mem, core):
    maps = (proc / "maps").read_text().splitlines()
    if not any(line.endswith(" " + str(core)) for line in maps):
        return None
    matches = []
    for line in maps:
        fields = line.split()
        if (len(fields) != 5 and not (len(fields) == 6 and fields[5] == "[heap]")) or fields[1] != "rw-p" or fields[4] != "0":
            continue
        lo, hi = (int(x, 16) for x in fields[0].split("-"))
        # Opera allocates DRAM with calloc. Exclude small buffers and huge arenas.
        if not 2 * MB <= hi - lo <= 128 * MB:
            continue
        try:
            data = os.pread(mem, hi - lo, lo)
        except OSError:
            continue  # mapping disappeared
        pos = data.find(SIGNATURE)
        while pos >= 0:
            base = pos - 0x742EC
            if (base >= 0 and base % 4 == 0 and base + 2 * MB <= len(data)
                    and data[base + 0x741FC:base + 0x74200] == POINTER):
                matches.append(lo + base)
            pos = data.find(SIGNATURE, pos + 1)
    if len(matches) > 1:
        raise RuntimeError("Ambiguous Opera RAM. Disable rewind and run-ahead.")
    return matches[0] if matches else None


def monitor(child, core, folder):
    proc = Path("/proc") / str(child.pid)
    sample = folder / "sample"
    temp = folder / "next"
    base = None
    while child.poll() is None:
        check_udp(proc)
        if str(core) in (proc / "maps").read_text():
            break
        time.sleep(0.1)
    if child.poll() is not None:
        return
    with (proc / "mem").open("rb", buffering=0) as memory:
        mem = memory.fileno()
        next_check = 0
        while child.poll() is None:
            if time.monotonic() >= next_check:
                check_udp(proc)
                next_check = time.monotonic() + 0.25
            if base is None:
                base = find_ram(proc, mem, core)
                if base is None:
                    time.sleep(0.25)
                    continue
                check_udp(proc)
                print(f"3DO DOOM: verified Opera RAM, no UDP listener on PID {child.pid}", flush=True)
            try:
                data = b"".join(os.pread(mem, size, base + offset)
                                for offset, size in FIELDS)
            except OSError:
                data = b""
            if len(data) != 200 or not data.startswith(SIGNATURE + POINTER):
                sample.unlink(missing_ok=True)
                base = None
                time.sleep(0.1)
                continue
            # Atomic replacement keeps the timer from seeing partial samples.
            with temp.open("xb") as output:
                output.write(struct.pack("<q", time.time_ns() // 1_000_000) + data)
            temp.replace(sample)
            time.sleep(1 / 120)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("retroarch", type=Path)
    parser.add_argument("-c", "--config", required=True, type=Path)
    parser.add_argument("--appendconfig", default="")
    parser.add_argument("-L", "--core", required=True, type=Path)
    parser.add_argument("disc", type=Path)
    args = parser.parse_args()
    configs = [Path(p).resolve(strict=True) for p in args.appendconfig.split("|") if p]
    for config in [args.config, *configs]:
        for line in config.read_text(encoding="utf-8-sig").splitlines():
            if re.match(r"\s*#\s*include\b", line, re.I):
                sys.exit(f"Use explicit config files instead of includes in {config}")
            if re.match(r"\s*network_cmd_enable\b", line, re.I) and not re.fullmatch(
                    r'\s*network_cmd_enable\s*=\s*("false"|false)\s*(#.*)?', line, re.I):
                sys.exit(f"Disable network_cmd_enable in {config} before launching")

    previous_mask = os.umask(0o077)
    runtime = Path(os.environ.get("XDG_RUNTIME_DIR", ""))
    info = runtime.lstat()
    if not (runtime.is_absolute() and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid() and not info.st_mode & 0o077):
        sys.exit("A private XDG_RUNTIME_DIR is required")
    folder = runtime / "doom3do"
    folder.mkdir(mode=0o700, exist_ok=True)
    lock = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    info = os.fstat(lock)
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        sys.exit("A private doom3do directory is required")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("Another Opera reader is running")
    sample = folder / "sample"
    sample.unlink(missing_ok=True)
    override = folder / "offline.cfg"
    if any("|" in str(path) for path in [*configs, override]):
        sys.exit("Appended config paths cannot contain |")
    (folder / "next").unlink(missing_ok=True)
    override.unlink(missing_ok=True)
    with override.open("x") as output:
        output.write('network_cmd_enable = "false"\nauto_overrides_enable = "false"\n'
                     'config_save_on_exit = "false"\n')
    configs.append(override)
    core = args.core.resolve(strict=True)
    command = [args.retroarch.resolve(strict=True), "-c", args.config.resolve(strict=True),
               "--appendconfig", "|".join(map(str, configs)),
               "-L", core, args.disc.absolute()]
    with subprocess.Popen(command, umask=previous_mask) as child:
        try:
            monitor(child, core, folder)
        except (OSError, RuntimeError, ValueError, KeyboardInterrupt) as error:
            if child.poll() is None:
                print(f"3DO DOOM: stopping RetroArch: {error}", file=sys.stderr)
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                return 1
        finally:
            sample.unlink(missing_ok=True)
        return child.wait()


if __name__ == "__main__":
    sys.exit(main())
