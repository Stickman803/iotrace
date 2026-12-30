"""Attribute Windows disk I/O to the process, command line and file behind it, from an ETW kernel trace."""
import argparse
import ctypes
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PARSER = os.path.join(HERE, "parser")
SOURCES = ("Program.cs", "iotrace.csproj")
HOME = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "iotrace")
TRACES = os.environ.get("IOTRACE_DIR") or os.path.join(HOME, "traces")
BUILD = os.path.join(HOME, "parser")
MIN_FREE = 10 * 2 ** 30
BASE = "process,thread,img,disk,file,hf"
OPTS = "-bs 1024 -nb 256 1024 -max 8192"
NO_WINDOW = 0x08000000
REDACTED = "(redacted)"
NEED_ADMIN = ("iotrace needs administrator rights: Windows only lets an elevated process control the NT Kernel Logger.\n"
              "Open Terminal with 'Run as administrator' and run the same command again. (Reading a trace with "
              "'iotrace report' does not need it.)")

_redact = None


def set_redact(pattern):
    global _redact
    _redact = re.compile(pattern, re.I) if pattern else None


def safe(text):
    return REDACTED if _redact and text and _redact.search(str(text)) else text


def safe_key(key):
    return "|".join(safe(f) for f in str(key).split("|"))


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except AttributeError:
        return False


def disk_map():
    ps = ("Get-Partition | Where-Object DriveLetter | ForEach-Object { '{0} {1}' -f $_.DiskNumber, $_.DriveLetter }")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60,
                             creationflags=NO_WINDOW).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    m = {}
    for line in out.split("\n"):
        parts = line.split()
        if len(parts) == 2 and parts[0].isdigit() and len(parts[1]) == 1 and parts[1].isalpha():
            m.setdefault(parts[0], []).append(parts[1].upper() + ":")
    return {k: " ".join(sorted(v)) for k, v in m.items()}


def powershell(cmd, timeout=120):
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd], capture_output=True,
                           text=True, timeout=timeout, creationflags=NO_WINDOW)
    except subprocess.TimeoutExpired:
        return "logman did not answer in %d s" % timeout
    return (p.stdout + p.stderr).strip()


def _q(s):
    return "'" + str(s).replace("'", "''") + "'"


_START = ("$o = logman start 'NT Kernel Logger' -p 'Windows Kernel Trace' {flags} -o {etl} -ets {opts} | Out-String; "
          "if ($LASTEXITCODE -eq 0) {{ 'KL STARTED' }} else {{ "
          "$q = logman query 'NT Kernel Logger' -ets | Out-String; "
          "if ($LASTEXITCODE -eq 0) {{ if ($q -match 'Output Location:[ \\t]*(\\S.*)') {{ 'KL BUSY ' + $Matches[1].Trim() }} "
          "else {{ 'KL BUSY' }} }} else {{ 'KL FAILED ' + $o.Trim() }} }}")
_STOP = ("$q = logman query 'NT Kernel Logger' -ets | Out-String; "
         "if ($LASTEXITCODE -ne 0) {{ 'KL IDLE' }} "
         "elseif ($q.ToLower().Contains({etl})) {{ logman stop 'NT Kernel Logger' -ets | Out-Null; "
         "if ($LASTEXITCODE -eq 0) {{ 'KL STOPPED' }} else {{ 'KL FAILED ' + $LASTEXITCODE }} }} "
         "elseif ($q -match 'Output Location:[ \\t]*(\\S.*)') {{ 'KL OTHER ' + $Matches[1].Trim() }} else {{ 'KL OTHER' }}")


def _said(out):
    m = re.search(r"^KL ([A-Z]+) ?(.*)$", out or "", re.M)
    return (m.group(1), m.group(2).strip()) if m else ("", out or "")


def kernel_start(etl, flags, opts=OPTS, wait=0.0, poll=10.0):
    etl = os.path.abspath(etl)
    cmd = _START.format(flags=_q("(%s)" % flags), etl=_q(etl), opts=opts)
    deadline = time.monotonic() + max(0.0, wait)
    while True:
        word, rest = _said(powershell(cmd))
        if word == "STARTED":
            return True, "kernel trace started: " + etl
        if word != "BUSY":
            return False, "the kernel trace did not start: " + rest
        holder = rest or "a session with no file"
        left = deadline - time.monotonic()
        if left <= 0:
            return False, "the kernel logger is busy with another trace (%s); waited %.0f s, not started" % (holder, wait)
        time.sleep(min(poll, left))


def kernel_stop(etl):
    etl = os.path.abspath(etl)
    word, rest = _said(powershell(_STOP.format(etl=_q(etl.lower()))))
    if word == "STOPPED":
        return True, "kernel trace stopped: " + etl
    if word == "IDLE":
        return False, "the kernel logger was not running"
    if word == "OTHER":
        return False, "the kernel logger is writing another trace (%s): left running" % (rest or "no file")
    return False, "could not stop the kernel trace: " + rest


def start(name, fileio, wait=600.0, timed=False):
    os.makedirs(TRACES, exist_ok=True)
    if shutil.disk_usage(TRACES).free < MIN_FREE:
        return 1, "under %d GB free at %s: not tracing (set IOTRACE_DIR to use another drive)" % (MIN_FREE >> 30, TRACES)
    etl = os.path.join(TRACES, name + ".etl")
    ok, msg = kernel_start(etl, BASE + (",fileio" if fileio or timed else "") + (",fileiocompletion" if timed else ""),
                           OPTS, wait)
    if ok:
        with open(os.path.join(TRACES, name + ".disks.json"), "w", encoding="utf-8") as f:
            json.dump(disk_map(), f)
    return (0 if ok else 1), msg


def stop(name, top=25, bucket=10, keep=False):
    etl = os.path.join(TRACES, name + ".etl")
    ok, msg = kernel_stop(etl)
    if not os.path.exists(etl):
        return 1, msg + "; no trace at " + etl
    return 0, msg + "\n" + report(parse(etl, bucket, keep), top)


def build():
    dll = os.path.join(BUILD, "bin", "iotrace.dll")
    newest = max(os.path.getmtime(os.path.join(PARSER, f)) for f in SOURCES)
    if os.path.exists(dll) and os.path.getmtime(dll) >= newest:
        return dll
    if not shutil.which("dotnet"):
        sys.exit("the trace parser needs the .NET 8 SDK (https://dotnet.microsoft.com/download/dotnet/8.0)")
    os.makedirs(BUILD, exist_ok=True)
    for f in SOURCES:
        shutil.copyfile(os.path.join(PARSER, f), os.path.join(BUILD, f))
    r = subprocess.run(["dotnet", "build", "-c", "Release", "-o", os.path.dirname(dll),
                        os.path.join(BUILD, "iotrace.csproj")], capture_output=True, text=True, creationflags=NO_WINDOW)
    if r.returncode:
        sys.exit("could not build the parser (needs the .NET 8 SDK and nuget.org as a source):\n" + r.stdout[-2000:])
    os.utime(dll)
    return dll


def parse(etl, bucket=10, keep=False):
    stem = etl
    for ext in (".etl", ".json"):
        if etl.lower().endswith(ext):
            stem = etl[:-len(ext)]
    raw, out = stem + ".etl", stem + ".json"
    if os.path.exists(raw) and not etl.lower().endswith(".json"):
        r = subprocess.run(["dotnet", build(), raw, out, str(bucket), _redact.pattern if _redact else ""],
                           capture_output=True, text=True, creationflags=NO_WINDOW)
        if r.returncode:
            sys.exit("the parser failed; the raw trace is kept for another try:\n" + r.stdout[-2000:] + r.stderr[-2000:])
        if not keep:
            try:
                os.remove(raw)
            except OSError as e:
                print("could not delete the raw trace: %s" % e, file=sys.stderr)
    elif not os.path.exists(out):
        sys.exit("no trace at " + raw)
    with open(out, encoding="utf-8") as f:
        return json.load(f)


def _top(d, n, key):
    return sorted(d.items(), key=lambda kv: -key(kv[1]))[:n]


def letters(j, disks=None):
    if disks is None:
        side = os.path.splitext(j.get("etl", ""))[0] + ".disks.json"
        try:
            with open(side, encoding="utf-8") as f:
                disks = json.load(f)
        except (OSError, ValueError):
            disks = disk_map()
    return {k: disks.get(k, "?") for k in j["diskNos"]}


def report(j, n=25, disks=None):
    w = lambda v: v[2] + v[1] / 1e6
    s = safe_key
    lines = ["%s, %d s, %d events, %d lost" % (j["start"], j["seconds"], j["events"], j["lost"]),
             "disks: " + "; ".join("disk%s %s" % kv for kv in sorted(letters(j, disks).items()))]
    if j.get("named"):
        lines.append("named: " + ", ".join("%s %d" % kv for kv in sorted(j["named"].items())))
    tot = {}
    for k, v in j["diskByProc"].items():
        d, op = k.split("|")[:2]
        t = tot.setdefault(d + " " + op, [0, 0, 0])
        for i in range(3):
            t[i] += v[i]
    lines += ["  %s: %d I/Os, %.0f MB, %.1f s busy" % (k, v[0], v[1] / 1e6, v[2] / 1000) for k, v in sorted(tot.items())]
    lines.append("by process:")
    lines += ["  %s  %d I/Os %.1f MB %.1f s" % (s(k)[:200], v[0], v[1] / 1e6, v[2] / 1000) for k, v in _top(j["diskByProc"], n, w)]
    lines.append("by file:")
    lines += ["  %s  %d I/Os %.1f MB %.1f s" % (s(k)[:240], v[0], v[1] / 1e6, v[2] / 1000) for k, v in _top(j["diskByFile"], n, w)]
    lines.append("by folder:")
    lines += ["  %s  %d I/Os %.1f MB %.1f s" % (s(k)[:200], v[0], v[1] / 1e6, v[2] / 1000) for k, v in _top(j["diskByDir"], n, w)]
    lines.append("busiest spans:")
    for k, v in _top(j["bucket"], 12, lambda v: v[2]):
        who = sorted(((kk.split("|", 2)[2], vv) for kk, vv in j["bucketProc"].items() if kk.startswith(k + "|")),
                     key=lambda x: -x[1])[:3]
        lines.append("  t+%ss %s: read %.0f MB, wrote %.0f MB, %.1f s busy <- %s" % (
            k.split("|")[0], k.split("|")[1], v[0] / 1e6, v[1] / 1e6, v[2] / 1000,
            "; ".join("%s %.1fs" % (s(p)[:90], b / 1000) for p, b in who)))
    lines.append("hard faults:")
    lines += ["  %s  %d faults %.1f MB" % (s(k)[:240], v[0], v[1] / 1e6) for k, v in _top(j["hf"], 12, lambda v: v[1])]
    if j.get("fio"):
        per = {}
        for k, v in j["fio"].items():
            p = k.rsplit("|", 1)[0]
            per[p] = per.get(p, 0) + v
        lines.append("file operations by process:")
        lines += ["  %s  %d" % (s(k)[:200], v) for k, v in _top(per, n, lambda v: v)]
        lines.append("file operations by process and folder:")
        lines += ["  %s  %d" % (s(k)[:240], v) for k, v in _top(j["fioDir"], n, lambda v: v)]
    lines += starts_report(j.get("starts") or [], j.get("seconds") or 0, n)
    lines += stalls_report(j, letters(j, disks), n)
    return "\n".join(lines)


def _clock(j):
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", str(j.get("start") or ""))
    if not m:
        return lambda t: "t+%.1fs" % t
    t0 = datetime.datetime.fromisoformat(m.group(1))
    return lambda t: (t0 + datetime.timedelta(seconds=t)).strftime("%H:%M:%S")


def stalls_report(j, lets, n=25):
    if not (j.get("prio") or j.get("slow") or j.get("fioSlow")):
        return []
    clock = _clock(j)
    disk = lambda dk: "%s %s" % (dk, lets.get(dk[4:], "?"))
    out = ["I/O by disk, op and priority: count, MB, mean ms, over 250 ms:"]
    for k, v in sorted((j.get("prio") or {}).items()):
        d, op, pr = k.split("|")
        out.append("  %s %s %-8s %8d %9.0f MB %8.1f ms %6d" % (disk(d), op, pr or "?", v[0], v[1] / 1e6,
                                                             v[2] / max(v[0], 1), v[3]))
    fh = j.get("flushHist") or {}
    if fh:
        out.append("device flushes:")
        out += ["  %s: %d, mean %.1f ms, max %.0f ms, %d over 100 ms, %d over 1 s" % (
            disk(k), v[0], v[1] / max(v[0], 1), v[2], v[3], v[4]) for k, v in sorted(fh.items())]
    byDisk = {}
    for k, b in (j.get("secW") or {}).items():
        t, d, p = k.split("|", 2)
        byDisk.setdefault(d, []).append((int(t), p, b))
    slow = sorted(j.get("slow") or [], key=lambda x: -x[4])
    if slow:
        out.append("slowest disk I/Os (%d of 250 ms or more): ended, disk, op, KB, ms in all / ms at the drive, "
                   "priority, process, file; then the biggest writers to that disk from 10 s before it to its end:"
                   % len(slow))
        for t, d, op, size, ms, svc, pr, proc, f in slow[:n]:
            lo, hi = t - ms / 1000.0 - 10, t
            w = {}
            for tt, p, b in byDisk.get(d, ()):
                if lo <= tt <= hi:
                    w[p] = w.get(p, 0) + b
            top = sorted(w.items(), key=lambda x: -x[1])[:3]
            out.append("  %s %s %s %.0f KB %.0f/%.0f ms %s %s %s" % (clock(t), disk(d), op, size / 1024, ms, svc,
                                                                   pr or "?", safe(proc)[:80], safe(f)[:120]))
            out.append("      wrote: " + ("; ".join("%s %.0f MB" % (safe(p)[:80], b / 1e6) for p, b in top) or "nothing"))
        per = {}
        for t, d, *_ in slow:
            k = d + " " + clock(t)[:5]
            per[k] = per.get(k, 0) + 1
        out.append("minutes with the most slow I/Os: " + ", ".join(
            "%s %s %d" % (disk(k.split()[0]), k.split()[1], v) for k, v in _top(per, 12, lambda v: v)))
    fs = sorted(j.get("fioSlow") or [], key=lambda x: -x[1])
    if fs:
        out.append("slowest file operations (%d of 500 ms or more, of %d timed): started, ms, op, process, file:"
                   % (len(fs), j.get("fioEnds") or 0))
        out += ["  %s %.0f ms %s %s %s" % (clock(t), ms, op, safe(p)[:90], safe(f)[:140]) for t, ms, op, p, f, _ in fs[:n]]
        per = {}
        for _, ms, op, p, f, _ in fs:
            k = op + " | " + p
            per[k] = per.get(k, 0) + 1
        out.append("slow file operations by op and process:")
        out += ["  %5d  %s" % (v, safe_key(k)[:200]) for k, v in _top(per, n, lambda v: v)]
    return out


def starts_report(starts, seconds, n=25):
    if not starts:
        return []
    per = max(seconds, 1) / 60
    out = ["process starts: %d, %.0f a minute" % (len(starts), len(starts) / per)]
    for title, key in (("by image", lambda x: x[1]), ("by parent", lambda x: (x[3] or ["?"])[0]),
                       ("by parent's parent", lambda x: (x[3][1:] or ["?"])[0])):
        c = {}
        for x in starts:
            k = key(x)
            c[k] = c.get(k, 0) + 1
        out.append("process starts " + title + ":")
        out += ["  %5d  %5.1f/min  %s" % (v, v / per, safe(k)[:200]) for k, v in _top(c, n, lambda v: v)]
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="iotrace", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("start", help="start a kernel trace (administrator)")
    s.add_argument("--name", default="trace")
    s.add_argument("--fileio", action="store_true", help="also record every file operation (large traces)")
    s.add_argument("--timed", action="store_true", help="also time every file operation (about twice --fileio)")
    s.add_argument("--wait", type=float, default=600.0, metavar="S",
                   help="seconds to wait if another trace holds the kernel logger (default 600)")
    t = sub.add_parser("stop", help="stop the trace and print its report (administrator)")
    t.add_argument("--name", default="trace")
    r = sub.add_parser("report", help="report on an .etl, or a .json from an earlier run")
    r.add_argument("trace")
    for p in (t, r):
        p.add_argument("--top", type=int, default=25, help="rows per section (default 25)")
        p.add_argument("--bucket", type=int, default=10, metavar="S", help="seconds per busy span (default 10)")
        p.add_argument("--redact", metavar="REGEX", help="hide file names and command lines that match")
    t.add_argument("--keep-etl", action="store_true", help="keep the raw .etl after summing it")
    a = ap.parse_args(argv)
    if a.cmd != "start":
        try:
            set_redact(a.redact)
        except re.error as e:
            ap.error("--redact is not a valid regex: %s" % e)
    if a.cmd != "report" and not is_admin():
        print(NEED_ADMIN, file=sys.stderr)
        return 1
    if a.cmd == "start":
        rc, out = start(a.name, a.fileio, a.wait, a.timed)
    elif a.cmd == "stop":
        rc, out = stop(a.name, a.top, a.bucket, a.keep_etl)
    else:
        rc, out = 0, report(parse(a.trace, a.bucket, keep=True), a.top)
    print(out)
    return rc


if __name__ == "__main__":
    sys.exit(main())
