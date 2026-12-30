# iotrace

Names the process, command line and file behind Windows disk I/O.

Task Manager says the disk is at 100%. `iotrace` records an ETW kernel trace while it happens and tells you that it was `python.exe C:\src\etl\export.py --all` writing `export.csv.tmp`, and that the 1.8 s stall in the search indexer was spent waiting above the drive, not in it.

## Why this is awkward on Windows

- **The process is not the whole answer.** "python.exe" or "svchost.exe" is rarely enough. You need the command line and the file.
- **Names arrive late.** A disk event carries a file key, not always a path. For files opened before the trace began, the kernel only gives the name when the file object goes away or the trace stops. `iotrace` reads the trace twice: names first, then I/O.
- **"Slow" can be two different things.** Each I/O has a total time and a time at the drive. A big gap between them means it waited in Windows (background I/O being held back, for example), not on the hardware. The report prints both, with the I/O priority.
- **There is one NT Kernel Logger.** Starting a second trace usually means killing the first. `iotrace` waits for the other trace to end, and `stop` only stops its own.

## Requirements

- Windows 10 or 11
- Python 3.9+ (no Python dependencies)
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0). The trace parser is a small C# program on Microsoft's [TraceEvent](https://www.nuget.org/packages/Microsoft.Diagnostics.Tracing.TraceEvent), built once on first use (this fetches the package from nuget.org).
- An elevated terminal for `start` and `stop`. `report` does not need one.

## Install

```
pip install git+https://github.com/Stickman803/iotrace
```

## Use

From a terminal opened with *Run as administrator*:

```
iotrace start
:: reproduce the problem
iotrace stop
```

`stop` ends the trace, sums it into a JSON file, deletes the raw `.etl` and prints the report. To see it again:

```
iotrace report %LOCALAPPDATA%\iotrace\traces\trace.json --top 50
```

| Option | |
|---|---|
| `--name N` | name the trace (`start`, `stop`) |
| `--fileio` | `start`: also record every file operation, cached ones included. Traces get large quickly |
| `--timed` | `start`: also time each file operation, to list the slowest. About twice the size of `--fileio` |
| `--wait S` | `start`: how long to wait for another kernel trace to finish (600) |
| `--top N`, `--bucket S` | `stop`, `report`: rows per section (25), seconds per busy span (10) |
| `--redact REGEX` | `stop`, `report`: replace matching file names and command lines with `(redacted)` |
| `--keep-etl` | `stop`: keep the raw trace |

`iotrace report file.etl` also reads kernel traces made by other tools, and leaves the `.etl` in place.

Traces go to `%LOCALAPPDATA%\iotrace\traces`. Set `IOTRACE_DIR` to put them on a disk other than the one you are investigating, because the trace itself writes. A trace is capped at 8 GB, and `start` wants 10 GB free.

## Example

Abridged, from synthetic events:

```
disks: disk0 C:; disk1 D:
  disk0 R: 301 I/Os, 20 MB, 5.4 s busy
  disk0 W: 400 I/Os, 1678 MB, 15.2 s busy
by file:
  disk0|W|python.exe [4120] python.exe C:\src\etl\export.py --all|C:\src\etl\out\export.csv.tmp  400 I/Os 1677.7 MB 15.2 s
  disk0|R|SearchIndexer.exe [7788] SearchIndexer.exe /Embedding|C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db  301 I/Os 19.7 MB 5.4 s
busiest spans:
  t+10s disk0: read 11 MB, wrote 839 MB, 9.6 s busy <- python.exe [4120] python.exe C:\src\etl\export.py --all 7.6s; SearchIndexer.exe [7788] SearchIndexer.exe /Embedding 2.0s
I/O by disk, op and priority: count, MB, mean ms, over 250 ms:
  disk0 C: R VeryLow       301        20 MB     18.1 ms      1
  disk0 C: W Normal        400      1678 MB     38.0 ms      0
slowest disk I/Os (...ms in all / ms at the drive, priority, process, file; then the biggest writers to that disk...):
  10:00:20 disk0 C: R 64 KB 1840/3 ms VeryLow SearchIndexer.exe [7788] SearchIndexer.exe /Embedding C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db
      wrote: python.exe [4120] python.exe C:\src\etl\export.py --all 923 MB
```

The full report also has folders, hard page faults, device flushes, process starts by image and by parent, and file operations when recorded.

## Limits

- "Busy" is summed response time. With several I/Os in flight it exceeds wall time.
- Cached writes are flushed later by the System process. They show up under System, and the file name tells you whose they were.
- Some I/O cannot be tied to a process. It is listed as `[-1]`.
- Finding out who holds the kernel logger relies on `logman`'s English output. On other display languages `start` still waits for a busy logger but cannot name its holder.
- **Reports and JSON files contain file names and full command lines**, which can include secrets. Read one, or use `--redact`, before sharing it. The raw `.etl` is never redacted.

## Tests

```
pip install -e .[test]
pytest
```

The parser tests replay synthetic events, so they need the .NET SDK but not administrator rights.

## License

MIT
