using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

bool replay = args.Length > 0 && args[0] == "--replay";
var a = replay ? args.Skip(1).ToArray() : args;
if (a.Length < 3) {
    Console.Error.WriteLine("usage: iotrace [--replay] <etl> <out.json> <bucketSec> [redact regex]");
    Environment.Exit(2);
}
var etl = a[0];
var outPath = a[1];
double bucketSec = double.Parse(a[2], CultureInfo.InvariantCulture);
var redact = a.Length > 3 && a[3] != "" ? new Regex(a[3], RegexOptions.IgnoreCase | RegexOptions.CultureInvariant) : null;
const string REDACTED = "(redacted)";
bool Hit(string s) => redact != null && redact.IsMatch(s);
string F(string s) => string.IsNullOrEmpty(s) ? "" : (Hit(s) ? REDACTED : s);

var names = new Dictionary<ulong, List<(double t, int op, string name)>>();
void NameEvent(ulong key, double tms, int op, string name) {
    if (string.IsNullOrEmpty(name)) return;
    if (!names.TryGetValue(key, out var l)) { l = new(); names[key] = l; }
    l.Add((tms, op, name));
}
var named = new Dictionary<string, double>();
string Name(ulong key, double tms, string given, bool count) {
    if (!string.IsNullOrEmpty(given)) { if (count) Add1(named, "direct", 1); return F(given); }
    if (key == 0) { if (count) Add1(named, "none", 1); return ""; }
    if (names.TryGetValue(key, out var l))
        foreach (var e in l)
            if (e.t >= tms && (e.op == 35 || e.op == 36)) { if (count) Add1(named, "late", 1); return F(e.name); }
    if (count) Add1(named, "unknown", 1);
    return "";
}

var label = new Dictionary<int, string>();
string Lab(int pid, string pname) {
    if (label.TryGetValue(pid, out var l)) return l;
    return F(pname ?? "?") + " [" + pid + "]";
}
string Trim(string s, int n) => s == null ? "" : (s.Length > n ? s.Substring(0, n) : s);
string PLabel(string image, string cmd) {
    var cl = (cmd ?? "").Replace("\"", "");
    return F(image ?? "?") + " " + (Hit(cl) ? REDACTED : Trim(cl, 240));
}

var procRecs = new Dictionary<int, List<(double t, bool start, string image, string cmd, int ppid)>>();
var startRaw = new List<(double tms, long unixMs, int pid)>();
void ProcRec(double tms, long unixMs, int pid, int ppid, string image, string cmd, bool start) {
    if (!procRecs.TryGetValue(pid, out var l)) { l = new(); procRecs[pid] = l; }
    l.Add((tms, start, image, cmd, ppid));
    if (start) startRaw.Add((tms, unixMs, pid));
}
(string image, string cmd, int ppid)? Who(int pid, double tms) {
    if (!procRecs.TryGetValue(pid, out var l)) return null;
    (double t, bool start, string image, string cmd, int ppid)? best = null;
    foreach (var r in l) if (r.start && r.t <= tms) best = r;
    if (best == null) foreach (var r in l) if (!r.start) { best = r; break; }
    return best == null ? null : (best.Value.image, best.Value.cmd, best.Value.ppid);
}
void Proc(int pid, string image, string cmd) {
    var cl = (cmd ?? "").Replace("\"", "");
    label[pid] = F(image) + " [" + pid + "] " + (Hit(cl) ? REDACTED : Trim(cl, 220));
}
string Drive(string f, int diskNo) {
    if (!string.IsNullOrEmpty(f) && f.Length > 2 && f[1] == ':') return f.Substring(0, 1).ToUpper();
    return "disk" + diskNo;
}
string Dir(string f, int depth) {
    if (string.IsNullOrEmpty(f)) return "(none)";
    var parts = f.Split('\\');
    return string.Join("\\", parts.Take(Math.Min(depth, parts.Length)));
}

var diskByProc = new Dictionary<string, double[]>();
var diskByFile = new Dictionary<string, double[]>();
var diskByDir = new Dictionary<string, double[]>();
var bucket = new Dictionary<string, double[]>();
var bucketProc = new Dictionary<string, double>();
var hf = new Dictionary<string, double[]>();
var fio = new Dictionary<string, double>();
var fioDir = new Dictionary<string, double>();
var fioBucket = new Dictionary<string, double>();
var diskNos = new Dictionary<int, Dictionary<string,double>>();

const double SLOW_MS = 250, FLUSH_KEEP_MS = 50, FIO_SLOW_MS = 500;
var slow = new List<object[]>();
var flushes = new List<object[]>();
var flushHist = new Dictionary<string, double[]>();
var sec = new Dictionary<string, double[]>();
var secW = new Dictionary<string, double>();
var prio = new Dictionary<string, double[]>();
var fioOpen = new Dictionary<ulong, (double tms, int pid, string pname, string op, ulong key, string name)>();
var fioSlow = new List<object[]>();
long fioEnds = 0;
double t0 = -1, tEnd = 0; long nEvents = 0;
string startTime = ""; long lost = 0;

void Add(Dictionary<string, double[]> d, string k, int n, params double[] v) {
    if (!d.TryGetValue(k, out var arr)) { arr = new double[n]; d[k] = arr; }
    for (int i = 0; i < v.Length; i++) arr[i] += v[i];
}
void Add1(Dictionary<string, double> d, string k, double v) { d.TryGetValue(k, out var x); d[k] = x + v; }

void Tick(double tms) { nEvents++; double t = tms / 1000.0; if (t0 < 0) t0 = t; tEnd = t; }
void Disk(double tms, int pid, string pname, ulong key, string given, int diskNo, string op, double size, double ms,
          double svc = 0, string pr = "") {
    double t = tms / 1000.0;
    var pl = Lab(pid, pname);
    var f = Name(key, tms, given, true) ?? "";
    var dk = "disk" + diskNo;
    var ts = ((long)t).ToString();
    Add(sec, ts + "|" + dk, 4, op == "R" ? size : 0, op == "W" ? size : 0, 1);
    var sa = sec[ts + "|" + dk]; if (ms > sa[3]) sa[3] = ms;
    if (op == "W") Add1(secW, ts + "|" + dk + "|" + pl, size);
    Add(prio, dk + "|" + op + "|" + pr, 4, 1, size, ms, ms >= SLOW_MS ? 1 : 0);
    if (ms >= SLOW_MS && slow.Count < 20000)
        slow.Add(new object[] { Math.Round(t, 3), dk, op, size, Math.Round(ms, 1), Math.Round(svc, 1), pr, pl, f });
    var drv = Drive(f, diskNo);
    if (!diskNos.TryGetValue(diskNo, out var m)) { m = new(); diskNos[diskNo] = m; }
    Add1(m, drv, 1);
    Add(diskByProc, "disk" + diskNo + "|" + op + "|" + pl, 3, 1, size, ms);
    Add(diskByFile, "disk" + diskNo + "|" + op + "|" + pl + "|" + f, 3, 1, size, ms);
    Add(diskByDir, "disk" + diskNo + "|" + op + "|" + Dir(f, 5), 3, 1, size, ms);
    var tb = ((int)(t / bucketSec) * bucketSec).ToString("F0");
    Add(bucket, tb + "|disk" + diskNo, 4, op == "R" ? size : 0, op == "W" ? size : 0, ms, 1);
    Add1(bucketProc, tb + "|disk" + diskNo + "|" + pl, ms);
}
void DiskFlush(double tms, int pid, string pname, int diskNo, double ms) {
    var dk = "disk" + diskNo;
    if (!flushHist.TryGetValue(dk, out var h)) { h = new double[5]; flushHist[dk] = h; }
    h[0]++; h[1] += ms; if (ms > h[2]) h[2] = ms; if (ms >= 100) h[3]++; if (ms >= 1000) h[4]++;
    if (ms >= FLUSH_KEEP_MS && flushes.Count < 20000)
        flushes.Add(new object[] { Math.Round(tms / 1000.0, 3), dk, Math.Round(ms, 1), Lab(pid, pname) });
}
void FileStart(ulong irp, double tms, int pid, string pname, string op, ulong key, string name) {
    if (irp == 0) return;
    if (fioOpen.Count > 400000) {
        var old = fioOpen.Where(x => x.Value.tms < tms - 300000).Select(x => x.Key).ToList();
        foreach (var o in old) fioOpen.Remove(o);
        if (fioOpen.Count > 400000) fioOpen.Clear();
    }
    fioOpen[irp] = (tms, pid, pname, op, key, name);
}
void FileEnd(ulong irp, double tms, int status) {
    fioEnds++;
    if (!fioOpen.TryGetValue(irp, out var s)) return;
    fioOpen.Remove(irp);
    if (s.op == "DirNotify") return;
    var ms = tms - s.tms;
    if (ms < FIO_SLOW_MS || fioSlow.Count >= 20000) return;
    var fname = s.op == "Create" ? F(s.name) : Name(s.key, s.tms, s.name, false);
    fioSlow.Add(new object[] { Math.Round(s.tms / 1000.0, 3), Math.Round(ms, 1), s.op, Lab(s.pid, s.pname), fname ?? "", status });
}
void HardFault(double tms, int pid, string pname, ulong key, string given, double bytes) {
    Add(hf, Lab(pid, pname) + "|" + Name(key, tms, given, false), 2, 1, bytes);
}
void FileOp(double tms, int pid, string pname, string op, ulong key, string given, bool create) {
    double t = tms / 1000.0;
    var fname = create ? F(given) : Name(key, tms, given, false);
    var pl = Lab(pid, pname);
    Add1(fio, pl + "|" + op, 1);
    Add1(fioDir, pl + "|" + Dir(fname, 6), 1);
    Add1(fioBucket, ((int)(t / bucketSec) * bucketSec).ToString("F0") + "|" + pl, 1);
}

if (!replay) {
    using (var s1 = new ETWTraceEventSource(etl)) {
        void N(FileIONameTraceData n) => NameEvent(n.FileKey, n.TimeStampRelativeMSec, (int)n.Opcode, n.FileName);
        s1.Kernel.FileIOName += N; s1.Kernel.FileIOFileCreate += N; s1.Kernel.FileIOFileDelete += N; s1.Kernel.FileIOFileRundown += N;
        s1.Process();
    }
    using (var src = new ETWTraceEventSource(etl)) {
        var k = src.Kernel;
        void PR(ProcessTraceData p, bool start) =>
            ProcRec(p.TimeStampRelativeMSec, new DateTimeOffset(p.TimeStamp).ToUnixTimeMilliseconds(), p.ProcessID,
                    p.ParentID, p.ImageFileName, p.CommandLine, start);
        k.ProcessStart += (ProcessTraceData p) => { Proc(p.ProcessID, p.ImageFileName, p.CommandLine); PR(p, true); };
        k.ProcessDCStart += (ProcessTraceData p) => { Proc(p.ProcessID, p.ImageFileName, p.CommandLine); PR(p, false); };
        k.ProcessDCStop += (ProcessTraceData p) => PR(p, false);
        k.ProcessStop += (ProcessTraceData p) => PR(p, false);
        k.DiskIORead += (DiskIOTraceData d) => Disk(d.TimeStampRelativeMSec, d.ProcessID, d.ProcessName, d.FileKey, d.FileName, d.DiskNumber, "R", d.TransferSize, d.ElapsedTimeMSec, d.DiskServiceTimeMSec, d.Priority.ToString());
        k.DiskIOWrite += (DiskIOTraceData d) => Disk(d.TimeStampRelativeMSec, d.ProcessID, d.ProcessName, d.FileKey, d.FileName, d.DiskNumber, "W", d.TransferSize, d.ElapsedTimeMSec, d.DiskServiceTimeMSec, d.Priority.ToString());
        k.DiskIOFlushBuffers += (DiskIOFlushBuffersTraceData d) => DiskFlush(d.TimeStampRelativeMSec, d.ProcessID, d.ProcessName, d.DiskNumber, d.ElapsedTimeMSec);
        k.FileIOOperationEnd += (FileIOOpEndTraceData d) => FileEnd(d.IrpPtr, d.TimeStampRelativeMSec, d.NtStatus);
        k.MemoryHardFault += (MemoryHardFaultTraceData h) => HardFault(h.TimeStampRelativeMSec, h.ProcessID, h.ProcessName, h.FileKey, h.FileName, h.ByteCount);
        k.All += (TraceEvent e) => {
            var tms = e.TimeStampRelativeMSec;
            Tick(tms);
            switch (e) {
                case FileIOCreateTraceData c: FileOp(tms, e.ProcessID, e.ProcessName, "Create", 0, c.FileName, true);
                    FileStart(c.IrpPtr, tms, e.ProcessID, e.ProcessName, "Create", 0, c.FileName); break;
                case FileIOReadWriteTraceData rw: FileOp(tms, e.ProcessID, e.ProcessName, e.OpcodeName, rw.FileKey, rw.FileName, false);
                    FileStart(rw.IrpPtr, tms, e.ProcessID, e.ProcessName, e.OpcodeName, rw.FileKey, rw.FileName); break;
                case FileIODirEnumTraceData de: FileOp(tms, e.ProcessID, e.ProcessName, e.OpcodeName, de.FileKey, de.DirectoryName, false);
                    FileStart(de.IrpPtr, tms, e.ProcessID, e.ProcessName, e.OpcodeName, de.FileKey, de.DirectoryName); break;
                case FileIOInfoTraceData inf: FileOp(tms, e.ProcessID, e.ProcessName, e.OpcodeName, inf.FileKey, inf.FileName, false);
                    FileStart(inf.IrpPtr, tms, e.ProcessID, e.ProcessName, e.OpcodeName, inf.FileKey, inf.FileName); break;
                case FileIOSimpleOpTraceData so: FileOp(tms, e.ProcessID, e.ProcessName, e.OpcodeName, so.FileKey, so.FileName, false);
                    FileStart(so.IrpPtr, tms, e.ProcessID, e.ProcessName, e.OpcodeName, so.FileKey, so.FileName); break;
            }
        };
        src.Process();
        startTime = src.SessionStartTime.ToString("o"); lost = src.EventsLost;
    }
} else {
    string S(JsonElement r, string key) => r.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
    double D(JsonElement r, string key) => r.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetDouble() : 0;
    var evs = File.ReadAllLines(etl).Where(l => !string.IsNullOrWhiteSpace(l)).Select(l => JsonDocument.Parse(l).RootElement).ToList();
    foreach (var r in evs)
        if (S(r, "e") == "name") NameEvent((ulong)D(r, "key"), D(r, "t"), (int)D(r, "op"), S(r, "name"));
    foreach (var r in evs) {
        double tms = D(r, "t"); int pid = (int)D(r, "pid"); var pname = S(r, "pname"); var key = (ulong)D(r, "key");
        Tick(tms);
        switch (S(r, "e")) {
            case "proc":
                Proc(pid, S(r, "image"), S(r, "cmd"));
                ProcRec(tms, (long)tms, pid, (int)D(r, "ppid"), S(r, "image"), S(r, "cmd"), S(r, "op") == "start");
                break;
            case "disk": Disk(tms, pid, pname, key, S(r, "file"), (int)D(r, "disk"), S(r, "op"), D(r, "size"), D(r, "ms"),
                              D(r, "svc"), S(r, "prio") ?? ""); break;
            case "flush": DiskFlush(tms, pid, pname, (int)D(r, "disk"), D(r, "ms")); break;
            case "fstart": FileStart((ulong)D(r, "irp"), tms, pid, pname, S(r, "op"), key, S(r, "file")); break;
            case "fend": FileEnd((ulong)D(r, "irp"), tms, (int)D(r, "status")); break;
            case "hf": HardFault(tms, pid, pname, key, S(r, "file"), D(r, "bytes")); break;
            case "fio": FileOp(tms, pid, pname, S(r, "op"), key, S(r, "file"), S(r, "op") == "Create"); break;
        }
    }
    startTime = "replay";
}

var starts = new List<object[]>();
foreach (var s in startRaw) {
    var me = Who(s.pid, s.tms);
    var up = new List<string>();
    int pp = me?.ppid ?? 0;
    for (int i = 0; i < 8 && pp > 0; i++) {
        var w = Who(pp, s.tms);
        if (w == null) { up.Add("? [" + pp + "]"); break; }
        up.Add(PLabel(w.Value.image, w.Value.cmd));
        if (w.Value.ppid == pp) break;
        pp = w.Value.ppid;
    }
    starts.Add(new object[] { s.unixMs, F(me?.image ?? "?"), PLabel(me?.image, me?.cmd), up });
}

var o = new Dictionary<string, object> {
    ["etl"] = F(etl), ["start"] = startTime, ["seconds"] = tEnd, ["events"] = nEvents,
    ["lost"] = lost, ["diskNos"] = diskNos, ["named"] = named,
    ["diskByProc"] = diskByProc, ["diskByFile"] = diskByFile.OrderByDescending(x => x.Value[2] + x.Value[1] / 1e6).Take(3000).ToDictionary(x => x.Key, x => x.Value),
    ["diskByDir"] = diskByDir, ["bucket"] = bucket,
    ["bucketProc"] = bucketProc.Where(x => x.Value > 1).ToDictionary(x => x.Key, x => x.Value),
    ["hf"] = hf.OrderByDescending(x => x.Value[1]).Take(2000).ToDictionary(x => x.Key, x => x.Value),
    ["fio"] = fio, ["fioDir"] = fioDir.OrderByDescending(x => x.Value).Take(3000).ToDictionary(x => x.Key, x => x.Value),
    ["fioBucket"] = fioBucket.Where(x => x.Value > 50).ToDictionary(x => x.Key, x => x.Value),
    ["starts"] = starts,
    ["slow"] = slow, ["flushes"] = flushes, ["flushHist"] = flushHist, ["prio"] = prio,
    ["sec"] = sec, ["secW"] = secW.Where(x => x.Value >= 65536).ToDictionary(x => x.Key, x => x.Value),
    ["fioSlow"] = fioSlow, ["fioEnds"] = fioEnds,
};
File.WriteAllText(outPath, JsonSerializer.Serialize(o));
Console.WriteLine($"events={nEvents} lost={lost} seconds={tEnd:F0} -> {F(outPath)}");
