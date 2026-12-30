import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from iotrace import cli as iotrace

TRACE = {"start": "2026-01-05T22:26:00", "seconds": 120, "events": 10, "lost": 0, "named": {"direct": 5, "late": 7},
         "diskNos": {"0": {"disk0": 208, "B": 53, "A": 55, "C": 1}, "2": {"A": 900}, "3": {"C": 400}},
         "diskByProc": {}, "diskByFile": {}, "diskByDir": {}, "bucket": {}, "bucketProc": {}, "hf": {}}

PATTERN = r"secret|\\vault\\"
HIDDEN = [
    r"D:\Secret\inbox\0001.pdf", r"C:\work\secret\library\example.md",
    r"\Device\HarddiskVolume3\Vault\1_0001.json", r"D:\SECRET\x.txt", r"D:\data\vault\rec.jsonl",
    r"\Device\HarddiskVolume3\data\VAULT\x.db",
]
SHOWN = [r"C:\src\app\main.py", r"D:\traces\trace.etl", r"svchost.exe [4] C:\Windows\system32\svchost.exe -k netsvcs", ""]


def _dotnet():
    return shutil.which("dotnet") and os.name == "nt"


class Letters(unittest.TestCase):
    def test_sidecar_map_wins_over_stray_file_names(self):
        with tempfile.TemporaryDirectory() as d:
            j = dict(TRACE, etl=os.path.join(d, "t.etl"))
            with open(os.path.join(d, "t.disks.json"), "w") as f:
                json.dump({"0": "B:", "2": "A:", "3": "C:"}, f)
            with mock.patch.object(iotrace, "disk_map", side_effect=AssertionError("live map read")):
                self.assertEqual(iotrace.letters(j), {"0": "B:", "2": "A:", "3": "C:"})
                out = iotrace.report(j)
            self.assertIn("disks: disk0 B:; disk2 A:; disk3 C:", out)
            self.assertIn("named: direct 5, late 7", out)

    def test_no_sidecar_reads_the_live_map_and_unknown_is_a_question_mark(self):
        j = dict(TRACE, etl=os.path.join(tempfile.gettempdir(), "no-such-trace.etl"))
        with mock.patch.object(iotrace, "disk_map", return_value={"2": "A:", "3": "C:"}):
            self.assertEqual(iotrace.letters(j), {"0": "?", "2": "A:", "3": "C:"})

    def test_disk_map_parses_get_partition(self):
        out = mock.Mock(stdout="2 A\n3 C\n0 B\n1 D\n3 E\n")
        with mock.patch.object(iotrace.subprocess, "run", return_value=out):
            self.assertEqual(iotrace.disk_map(), {"0": "B:", "1": "D:", "2": "A:", "3": "C: E:"})


class Redact(unittest.TestCase):
    def setUp(self):
        iotrace.set_redact(PATTERN)
        self.addCleanup(iotrace.set_redact, None)

    def test_matches_are_hidden_and_nothing_else(self):
        self.assertEqual([iotrace.safe(n) for n in HIDDEN], ["(redacted)"] * len(HIDDEN))
        self.assertEqual([iotrace.safe(n) for n in SHOWN], SHOWN)

    def test_no_pattern_hides_nothing(self):
        iotrace.set_redact(None)
        self.assertEqual([iotrace.safe(n) for n in HIDDEN], HIDDEN)

    def test_a_key_keeps_its_other_fields(self):
        self.assertEqual(iotrace.safe_key(r"disk2|R|python.exe [12] python x.py|" + HIDDEN[0]),
                         "disk2|R|python.exe [12] python x.py|(redacted)")

    def test_a_json_summed_without_a_pattern_is_redacted_when_reported(self):
        f, p = HIDDEN[0], "python.exe [12] python x.py " + HIDDEN[4]
        j = dict(TRACE, etl="t.etl", diskByProc={"disk2|R|" + p: [1, 4096, 1], "disk3|R|server.exe [9]": [2, 8192, 2]},
                 diskByFile={"disk2|R|server.exe [9]|" + f: [1, 4096, 1]}, diskByDir={"disk2|R|D:\\Secret\\inbox": [1, 1, 1]},
                 bucket={"0|disk2": [4096, 0, 1, 1]}, bucketProc={"0|disk2|" + p: 3}, hf={"server.exe [9]|" + f: [1, 4096]},
                 fio={p + "|Read": 3}, fioDir={p + "|" + f: 3})
        out = iotrace.report(j, disks={"2": "D:", "3": "C:"})
        self.assertIsNone(re.search(PATTERN, out, re.I), out)
        self.assertIn("(redacted)", out)
        self.assertIn("server.exe [9]", out)


class Parse(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.etl = os.path.join(self.d, "t.etl")
        with open(self.etl, "wb") as f:
            f.write(b"raw")
        self.seen = []

    def parser(self, argv, **kw):
        self.seen.append(argv)
        with open(argv[3], "w", encoding="utf-8") as f:
            json.dump(dict(TRACE, etl=self.etl), f)
        return mock.Mock(returncode=0, stdout="", stderr="")

    def parse(self, run, *a, **kw):
        with mock.patch.object(iotrace, "build", return_value="x.dll"), mock.patch.object(iotrace.subprocess, "run", run):
            return iotrace.parse(*a, **kw)

    def test_the_raw_trace_goes_once_summed_and_the_json_answers_after(self):
        iotrace.set_redact(PATTERN)
        self.addCleanup(iotrace.set_redact, None)
        self.assertEqual(self.parse(self.parser, self.etl)["events"], 10)
        self.assertEqual(self.seen[0][-1], PATTERN)
        self.assertFalse(os.path.exists(self.etl))
        self.assertEqual(self.parse(self.parser, self.etl)["events"], 10)
        self.assertEqual(len(self.seen), 1)

    def test_keep_leaves_the_raw_trace(self):
        self.parse(self.parser, self.etl, keep=True)
        self.assertTrue(os.path.exists(self.etl))

    def test_a_failed_parse_keeps_the_trace(self):
        with self.assertRaises(SystemExit) as e:
            self.parse(lambda *a, **k: mock.Mock(returncode=1, stdout="", stderr="bad file"), self.etl)
        self.assertIn("bad file", e.exception.code)
        self.assertTrue(os.path.exists(self.etl))


class Admin(unittest.TestCase):
    def test_start_and_stop_refuse_without_admin_and_touch_nothing(self):
        for cmd in ("start", "stop"):
            err = io.StringIO()
            with mock.patch.object(iotrace, "is_admin", return_value=False), \
                    mock.patch.object(iotrace, "powershell", side_effect=AssertionError("ran logman")), \
                    contextlib.redirect_stderr(err):
                self.assertEqual(iotrace.main([cmd]), 1)
            self.assertIn("Run as administrator", err.getvalue())

    def test_report_needs_no_admin(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            with open(p, "w") as f:
                json.dump(dict(TRACE, etl="t.etl"), f)
            out = io.StringIO()
            with mock.patch.object(iotrace, "is_admin", side_effect=AssertionError("asked")), \
                    mock.patch.object(iotrace, "disk_map", return_value={}), contextlib.redirect_stdout(out):
                self.assertEqual(iotrace.main(["report", p]), 0)
            self.assertIn("120 s, 10 events", out.getvalue())


@unittest.skipUnless(_dotnet(), "the parser needs the .NET 8 SDK on Windows")
class Parser(unittest.TestCase):
    EVENTS = [
        {"e": "name", "key": 7, "t": 5, "op": 36, "name": HIDDEN[0]},
        {"e": "name", "key": 8, "t": 5, "op": 36, "name": r"C:\data\x.bin"},
        {"e": "proc", "t": 0, "pid": 10, "image": "python.exe", "cmd": 'python tool.py "' + HIDDEN[1] + '"'},
        {"e": "proc", "t": 0, "pid": 11, "image": "server.exe", "cmd": r"server.exe --model C:\data\x.bin"},
        {"e": "disk", "t": 1, "pid": 10, "pname": "python.exe", "key": 7, "file": "", "disk": 2, "op": "R", "size": 4096, "ms": 1},
        {"e": "disk", "t": 1, "pid": 11, "pname": "server.exe", "key": 8, "file": "", "disk": 3, "op": "R", "size": 8192, "ms": 2},
        {"e": "disk", "t": 2, "pid": 11, "pname": "server.exe", "key": 0, "file": HIDDEN[5], "disk": 2, "op": "W", "size": 100, "ms": 1},
        {"e": "hf", "t": 2, "pid": 11, "pname": "server.exe", "key": 0, "file": HIDDEN[4], "bytes": 4096},
        {"e": "fio", "t": 3, "pid": 12, "pname": "editor.exe", "op": "Create", "key": 0, "file": HIDDEN[2]},
        {"e": "fio", "t": 3, "pid": 12, "pname": "editor.exe", "op": "Read", "key": 7, "file": ""},
    ]

    def _run(self, d, *redact):
        ev = os.path.join(d, "ev.jsonl")
        with open(ev, "w", encoding="utf-8") as f:
            f.write("\n".join(json.dumps(e) for e in self.EVENTS))
        out = os.path.join(d, "out.json")
        r = subprocess.run(["dotnet", iotrace.build(), "--replay", ev, out, "10"] + list(redact), capture_output=True,
                           text=True)
        return r, out

    def test_no_redacted_name_reaches_the_json(self):
        with tempfile.TemporaryDirectory() as d:
            r, out = self._run(d, PATTERN)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(out, encoding="utf-8") as f:
                text = f.read()
            self.assertIsNone(re.search(PATTERN, text, re.I), text)
            j = json.loads(text)
            self.assertIn("disk2|R|python.exe [10] (redacted)|(redacted)", j["diskByFile"])
            self.assertIn(r"disk3|R|server.exe [11] server.exe --model C:\data\x.bin|C:\data\x.bin", j["diskByFile"])
            self.assertEqual(j["fioDir"], {"editor.exe [12]|(redacted)": 2})
            self.assertEqual(list(j["hf"]), [r"server.exe [11] server.exe --model C:\data\x.bin|(redacted)"])
            self.assertEqual(j["named"], {"late": 2, "direct": 1})

    def test_process_starts_carry_their_parents_redacted(self):
        ev = [
            {"e": "proc", "t": 0, "pid": 20, "ppid": 4, "image": "pythonw.exe", "cmd": r"pythonw C:\src\x\watch.py"},
            {"e": "proc", "t": 0, "pid": 21, "ppid": 4, "image": "python.exe", "cmd": 'python q.py "' + HIDDEN[1] + '"'},
            {"e": "proc", "t": 10, "pid": 30, "ppid": 20, "image": "bash.exe", "cmd": "bash -c git status", "op": "start"},
            {"e": "proc", "t": 11, "pid": 31, "ppid": 30, "image": "git.exe", "cmd": "git status", "op": "start"},
            {"e": "proc", "t": 12, "pid": 32, "ppid": 21, "image": "git.exe", "cmd": "git log", "op": "start"},
        ]
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "ev.jsonl")
            with open(p, "w", encoding="utf-8") as f:
                f.write("\n".join(json.dumps(e) for e in ev))
            out = os.path.join(d, "out.json")
            r = subprocess.run(["dotnet", iotrace.build(), "--replay", p, out, "10", PATTERN], capture_output=True,
                               text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(out, encoding="utf-8") as f:
                text = f.read()
            self.assertIsNone(re.search(PATTERN, text, re.I), text)
            st = json.loads(text)["starts"]
        self.assertEqual([x[1] for x in st], ["bash.exe", "git.exe", "git.exe"])
        self.assertEqual(st[1][3][:2], ["bash.exe bash -c git status", r"pythonw.exe pythonw C:\src\x\watch.py"])
        self.assertEqual(st[2][3][0], "python.exe (redacted)")
        rep = "\n".join(iotrace.starts_report(st, 60))
        self.assertIn("process starts: 3, 3 a minute", rep)
        self.assertIn("2    2.0/min  git.exe", rep)

    def test_stalls_keep_slow_io_flushes_and_slow_file_ops_redacted(self):
        ev = [
            {"e": "proc", "t": 0, "pid": 11, "image": "server.exe", "cmd": r"server.exe --model C:\data\x.bin"},
            {"e": "proc", "t": 0, "pid": 12, "image": "git.exe", "cmd": "git commit"},
            {"e": "disk", "t": 1000, "pid": 12, "pname": "git.exe", "key": 0, "file": r"C:\src\.git\objects\pack\p.pack",
             "disk": 3, "op": "W", "size": 64 * 2 ** 20, "ms": 3, "svc": 3, "prio": "Normal"},
            {"e": "disk", "t": 9000, "pid": 11, "pname": "server.exe", "key": 0, "file": HIDDEN[0], "disk": 3,
             "op": "W", "size": 4096, "ms": 7000, "svc": 2, "prio": "VeryLow"},
            {"e": "disk", "t": 9100, "pid": 11, "pname": "server.exe", "key": 0, "file": r"C:\data\x.bin", "disk": 3,
             "op": "R", "size": 4096, "ms": 1, "svc": 1, "prio": "Normal"},
            {"e": "flush", "t": 9200, "pid": 12, "pname": "git.exe", "disk": 3, "ms": 120},
            {"e": "flush", "t": 9300, "pid": 12, "pname": "git.exe", "disk": 3, "ms": 2},
            {"e": "fstart", "t": 2000, "pid": 12, "pname": "git.exe", "op": "Flush", "irp": 99, "key": 0, "file": HIDDEN[2]},
            {"e": "fend", "t": 17000, "irp": 99, "status": 0},
            {"e": "fstart", "t": 2000, "pid": 12, "pname": "git.exe", "op": "Close", "irp": 98, "key": 0, "file": "x"},
            {"e": "fend", "t": 2001, "irp": 98, "status": 0},
            {"e": "fstart", "t": 2000, "pid": 12, "pname": "git.exe", "op": "DirNotify", "irp": 97, "key": 0, "file": "C:\\src"},
            {"e": "fend", "t": 90000, "irp": 97, "status": 0},
        ]
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "ev.jsonl")
            with open(p, "w", encoding="utf-8") as f:
                f.write("\n".join(json.dumps(e) for e in ev))
            out = os.path.join(d, "out.json")
            r = subprocess.run(["dotnet", iotrace.build(), "--replay", p, out, "10", PATTERN], capture_output=True,
                               text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(out, encoding="utf-8") as f:
                text = f.read()
            self.assertIsNone(re.search(PATTERN, text, re.I), text)
            j = json.loads(text)
        self.assertEqual(len(j["slow"]), 1)
        t, dk, op, size, ms, svc, pr, proc, f = j["slow"][0]
        self.assertEqual((dk, op, ms, svc, pr, f), ("disk3", "W", 7000, 2, "VeryLow", "(redacted)"))
        self.assertEqual(j["flushHist"]["disk3"][:1] + j["flushHist"]["disk3"][2:], [2, 120, 1, 0])
        self.assertEqual(len(j["flushes"]), 1)
        self.assertEqual(j["prio"]["disk3|W|VeryLow"], [1, 4096, 7000, 1])
        self.assertEqual([x[1:3] + x[4:5] for x in j["fioSlow"]], [[15000, "Flush", "(redacted)"]])
        self.assertEqual(j["fioEnds"], 3)
        rep = "\n".join(iotrace.stalls_report(dict(j, start="2026-12-14T19:00:00.1234567-05:00"), {"3": "C:"}))
        self.assertIsNone(re.search(PATTERN, rep, re.I), rep)
        self.assertIn("19:00:09 disk3 C: W 4 KB 7000/2 ms VeryLow server.exe [11]", rep)
        self.assertIn("wrote: git.exe [12] git commit 67 MB", rep)
        self.assertIn("disk3 C:: 2, mean 61.0 ms, max 120 ms, 1 over 100 ms, 0 over 1 s", rep)
        self.assertIn("19:00:02 15000 ms Flush git.exe [12] git commit (redacted)", rep)

    def test_without_a_pattern_every_name_is_written(self):
        with tempfile.TemporaryDirectory() as d:
            r, out = self._run(d)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(out, encoding="utf-8") as f:
                j = json.load(f)
        self.assertEqual(j["fioDir"], {"editor.exe [12]|" + HIDDEN[2]: 1, "editor.exe [12]|" + HIDDEN[0]: 1})


class Lock(unittest.TestCase):

    def setUp(self):
        self.calls = []
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def shell(self, answers):
        def el(cmd, timeout=120):
            self.calls.append(cmd)
            return answers.pop(0) if len(answers) > 1 else answers[0]
        return el

    def test_start_waits_for_another_trace_and_never_stops_it(self):
        with mock.patch.object(iotrace, "powershell", self.shell(["KL BUSY D:\\other\\x.etl", "KL STARTED"])), \
                mock.patch.object(iotrace, "TRACES", self.d), mock.patch.object(iotrace, "MIN_FREE", 0), \
                mock.patch.object(iotrace, "disk_map", return_value={"2": "A:"}), \
                mock.patch.object(iotrace.time, "sleep") as slept:
            rc, msg = iotrace.start("t", False, wait=60)
        self.assertEqual(rc, 0, msg)
        self.assertEqual(len(self.calls), 2)
        self.assertTrue(slept.called)
        self.assertFalse([c for c in self.calls if "logman stop" in c.lower()], self.calls)
        self.assertIn("logman start 'NT Kernel Logger'", self.calls[0])
        self.assertTrue(os.path.exists(os.path.join(self.d, "t.disks.json")))

    def test_a_busy_logger_past_the_wait_is_left_running_and_its_holder_named(self):
        el = self.shell(["KL BUSY " + SHOWN[1]])
        with mock.patch.object(iotrace, "powershell", el), mock.patch.object(iotrace.time, "sleep"):
            ok, msg = iotrace.kernel_start(os.path.join(self.d, "t.etl"), "process,disk", wait=0)
        self.assertFalse(ok)
        self.assertIn("busy", msg)
        self.assertIn(SHOWN[1], msg)
        self.assertFalse([c for c in self.calls if "logman stop" in c.lower()])

    def test_stop_ends_only_its_own_trace(self):
        etl = os.path.join(self.d, "t.etl")
        with mock.patch.object(iotrace, "powershell", self.shell(["KL OTHER D:\\iotrace\\other.etl"])):
            ok, msg = iotrace.kernel_stop(etl)
        self.assertFalse(ok)
        self.assertIn("left running", msg)
        self.assertEqual(len(self.calls), 1)
        stop_cmd = self.calls[0]
        self.assertIn(".Contains(%s)" % iotrace._q(os.path.abspath(etl).lower()), stop_cmd)
        self.assertLess(stop_cmd.index(".Contains("), stop_cmd.index("logman stop"))
        with mock.patch.object(iotrace, "powershell", self.shell(["KL STOPPED"])):
            self.assertTrue(iotrace.kernel_stop(etl)[0])

    @unittest.skipUnless(os.name == "nt", "PowerShell's parser")
    def test_the_scripts_parse_as_powershell(self):
        cmds = [iotrace._START.format(flags=iotrace._q("(process,disk)"), etl=iotrace._q(r"D:\traces\it's.etl"),
                                      opts=iotrace.OPTS), iotrace._STOP.format(etl=iotrace._q(r"d:\traces\it's.etl"))]
        for c in cmds:
            ps = ("$e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($env:CMD, [ref]$null, [ref]$e); "
                  "$e.Count")
            r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True,
                               env=dict(os.environ, CMD=c), timeout=60)
            self.assertEqual(r.stdout.strip(), "0", c + r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
