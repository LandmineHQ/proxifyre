# ProxiFyre

ProxiFyre is a Windows-only .NET 10 WPF direct traffic relay for selected
applications. It identifies outbound IPv4/IPv6 TCP and UDP traffic by process,
relays matching traffic through an injected NativeAOT module, and injects
responses back to the application without opening local listening ports.

## UU Accelerator Patch

The UI provides optional runtime compatibility patching for UU's
`local_proxy.dll` policy checks. The patch changes only the loaded process
image, preserves UU process matching and the installed DLL signature, and uses
validated function signatures to support compatible UU builds.

- [English implementation reference](docs/UU_ACCELERATOR.md)
- [简体中文实现说明](docs/UU_ACCELERATOR.zh-CN.md)

The repository architecture map is in `REPO_MAP.md`.

## Operator Console

The WPF shell is a light technical console with flat panel surfaces, explicit
status colors, and navigation in the left rail.
Use `Ctrl+1` through `Ctrl+6` to switch pages. Page objects and their filters,
selection, and scroll state survive navigation. `Ctrl+F` focuses the search box
on Connections, Application Rules, or Logs; `F5` refreshes the current page.

| Page | Operator functions |
| --- | --- |
| Overview | Start, stop, cancel start, reload configuration, and inspect lifecycle state and session counters. |
| Connections | Filter by All/Relayed/Passed/TCP/UDP/Live, search, select a row for details, copy a row, clear selection, prune closed rows, or pause the view refresh. |
| Application Rules | Set the module target process name, add a custom rule (typed, executable, or directory), search, edit, enable/disable, and remove process/path rules. |
| Logs | Filter by severity, category/source, and text; copy visible or selected rows; reveal a known log directory when the host supplies it; pause automatic scrolling. |
| Diagnostics | Inspect native assets and SCM state, copy a plain-text report, or export the current report as JSON. |
| Settings | Control the UU runtime patch and the `detailed` relay-logging setting. |

Lifecycle states are Idle, Validating, Injecting, Starting, Running, Stopping,
Faulted, and Canceled. Cancellation is only accepted before Starting, because
once the module receives `RUN` it may already have consumed the brokered
WinDivert handles. Pause on Connections affects only the projected view, not
telemetry ingestion or relay traffic. Pausing log auto-scroll likewise does
not stop log reception. The Connections page inherits the byte-attribution
limitations described below.

### Module control plane

The injected module keeps its Win32 transport, command authorization, relay
lifetime, and logging in separate layers under
`src/ProxiFyre/ModuleLoading/Control/` and `src/ProxiFyre.Module/Control/`, all
wired once by `ModuleHost`. One lifecycle gate serializes `RUN`, `RELOAD`,
`STOP`, and fault teardown. `RUN` and `RELOAD` acquire it with a zero timeout so
a control message is never blocked while a previous generation disposes; `STOP`
transfers gate ownership to its background stop task, which releases it only
after the engine and its telemetry client are gone. Accepting `STOP` therefore
means "the stop was requested", not "the relay has finished stopping".

### Host orchestration

The UI-side controller keeps only orchestration. `AotModuleController` runs the
start sequence (validate, resolve target, stage runtime, inject, send `RUN`) and
holds one operation gate that serializes start, attach, reload, stop, and
dispose. Everything else is a service under
`src/ProxiFyre/ModuleLoading/Host/`: connection state, command framing, the RUN
handle-ownership policy, the heartbeat schedule, runtime staging, target
ranking, and injection. Those types compile into `ProxiFyre.dll` only; the
NativeAOT module never links them.

The policy that matters most is the asymmetric one. A `RUN` reply of `Accepted`
transfers the brokered WinDivert handles to the target, `AlreadyRunning`,
`Rejected`, `RetryLater`, and transport failures close the new pair, and only a
`WM_COPYDATA` timeout (`1460`) retains them, because the target may already own
what the UI can no longer prove unused.

### Process attribution and direct passes

`NETWORK` capture does not carry a PID. ProxiFyre uses `FLOW` events, with
Windows TCP/UDP IP Helper table fallback for initial flows. Relay-owned sockets
are excluded to prevent recursive capture, UDP sockets remain pinned to the
captured interface, and target-generation checks survive reconfiguration.

A direct-pass row preserves the captured packet's normal OS path. Its reason is
one of:

- `RuleNotMatched`: no enabled application rule matched;
- `RelayProcessExcluded`: the socket belongs to the relay process;
- `BroadcastMulticast`: broadcast or multicast;
- `NonInitialTcp`: not an initial TCP packet;
- `OwnerUnavailable` or `ProcessIdentityUnavailable`: owner attribution failed;
- `InterfaceUnavailable`: no usable interface index;
- `RelayCapacity` or `QueueSaturated`: bounded relay state was full;
- `SendFailed`: forwarding failed and the original packet was retained;
- `Unspecified`: no more specific reason was supplied.

Only relayed TCP byte totals are exact per connection. A UDP row represents a
lease and may share one outbound socket across remote endpoints, so its bytes
cannot be attributed exactly to one remote. UDP packet counts are retained but
byte totals are unattributed; zeros must not be read as proof of zero bytes.
Direct-pass bytes are not counted either.

## WinDivert Diagnostics

Native assets use the official WinDivert 2.2.2 package with pinned SHA-256
hashes. Runtime staging verifies source, temporary copy, and destination
hashes. The module copy is named `ProxiFyre.Module.<SHA256>.dll` under
`runtime/<Debug|Release>`. A native directory of 248 characters or more fails
the diagnostic's asset-directory check; install under a shorter path.
ProxiFyre does not patch, resign, or replace the signed `WinDivert64.sys`.

Run the built application directly for a machine diagnostic:

```powershell
.\artifacts\bin\ProxiFyre\debug_win-x64\ProxiFyre.exe --diagnose-windivert
.\artifacts\bin\ProxiFyre\debug_win-x64\ProxiFyre.exe --diagnose-windivert --no-open-probe --report .\windivert-report.txt --json .\windivert-diagnostic.json
```

| Option | Meaning |
| --- | --- |
| `--native-directory <path>` | Locate `WinDivert.dll` and `WinDivert64.sys`. Default: the executable directory. The directory cannot be changed after native loading in that process. |
| `--report <path>` | Write a UTF-8 plain-text report to this path (also printed to stdout). |
| `--json <path>` | Write JSON to this path; this is not a stdout boolean flag. |
| `--no-open-probe` | Skip NETWORK/FLOW handle opens only. Asset/hash checks, SCM inspection, and native-DLL loading still occur. |

The default handle probes normally require Administrator privileges and can
trigger the official driver's demand-start service creation/load, although the
diagnostic itself does not issue installation or service-control commands.
`WinDivertServiceDiagnostics.Inspect` is read-only: it queries the
`windivert` service status and ImagePath without creating, modifying, starting,
or stopping a service or editing the registry. Skipping the probe does not
validate driver opening or relay readiness.

Exit code `1` denotes a failed check or report-write error; `0` means no check
was marked `Fail`. WARN/SKIP results must not be presented as a successful
real-driver test. The Diagnostics page runs without an open probe and implements
only plain-text clipboard copy and JSON file export, not connection/log export.

## Logging and Telemetry

Structured records have timestamp, level (`Trace`/`Debug`/`Info`/`Warn`/`Error`),
category, source, message, and optional detail. File lines contain timestamp,
level, category, and message; source is retained for structured/UI display.
`CoreLogger` queues at most 8192 records and performs file I/O asynchronously.
The core log rotates after 8 MiB and retains three archives
(`proxifyre-core.1.log` through `.3.log`).

The queue drops records under saturation and emits a later WARN summary rather
than blocking relay/UI callers. `CoreLogger` records sink failures through its
error state and best-effort stderr/debug output; it does not turn unavailable
persistence into success. A disabled/unavailable writer and shutdown drain
timeout can lose records, so neither console logging nor log-file presence is a
durability guarantee. `detailed` defaults to disabled and controls additional
relay diagnostics; an accepted reload applies the setting without restarting
the relay.

Connection telemetry uses an optional secured named pipe and never gates
packet handling. The relay data plane only performs atomic in-memory byte adds;
one sampling task reads them once a second, converts them to rates against a
monotonic clock, and publishes the resulting summary. Lifecycle messages and
WARN/ERROR records still use the structured log; high-frequency traffic samples
never become log lines.

Summaries are state, not events: a summary still waiting behind connection
frames is replaced by the newest sample, so a slow or absent reader sees
current rates instead of replaying a backlog. A discarded delta forces the next
write to be a full snapshot, and every fresh connection starts with one. The v2
frames provide summaries, full connection sets, upserts, and removals; a new
epoch restarts the displayed set and old epochs are ignored. The bounded
publisher can still drop full frames, so lack of fresh rows is not proof of an
empty relay registry.

The overview, the Connections page, and the bottom status bar read one
`ConnectionTelemetryStore`. A summary is applied even when the relay has no
connection rows, so aggregate rates do not disappear from the page. The store
distinguishes "no telemetry yet" from "telemetry received, zero connections",
rejects a late summary sequence within one epoch, and marks six seconds of
silence as stale.

A client with nothing to publish notices a closed pipe only on its next write,
so reconnection is driven by the relay's aggregate summary (about once per
second) rather than by an idle timer. The line reader keeps the characters that
follow the first newline inside one buffer, because the pipe can legitimately
deliver a summary, a batch header, and connection records in a single write.
`TrafficTelemetryServer.MaxClients` is 8 concurrently served relays; the pipe
name is created with `MaxClients + 2` instances (security anchor, one parked
accept, and the eight serving slots), so the instance count is not the client
limit.

## Build

### Requirements

- Windows 10 or Windows 11, x64.
- .NET 10 SDK.
- Visual Studio Build Tools with the C++ desktop workload for NativeAOT.
- PowerShell.

Administrator privileges are required for the signed WinDivert driver, not
for a normal build or the driver-free self-tests.

### Commands

From the repository root, build Debug:

```powershell
.\scripts\proxifyre.ps1 build
```

Build and package Release:

```powershell
.\scripts\proxifyre.ps1 build -Configuration Release
.\scripts\proxifyre.ps1 package -Configuration Release
```

The wrapper publishes the NativeAOT module, probe, and test host, then builds
the managed solution. Main outputs are written to:

- `artifacts/bin/ProxiFyre/<debug|release>_win-x64/`
- `artifacts/native/<Debug|Release>/`

Packaging consumes the Release build and creates
`release/proxifyre-win-x64.zip`.

## Tests

**`.\scripts\proxifyre.ps1 test` never builds or refreshes binaries. Build
first with the same configuration after every relevant source change.** The
wrapper directly runs
`artifacts/bin/TrafficTest/<debug|release>_win-x64/TrafficTest.exe`.

```powershell
.\scripts\proxifyre.ps1 build -Configuration Debug
.\scripts\proxifyre.ps1 test packet-selftest -Configuration Debug
.\scripts\proxifyre.ps1 test module-selftest -Configuration Debug
.\scripts\proxifyre.ps1 test host-selftest -Configuration Debug
.\scripts\proxifyre.ps1 test tcp-selftest -Configuration Debug
.\scripts\proxifyre.ps1 test udp-selftest -Configuration Debug
.\scripts\proxifyre.ps1 test ui-selftest -Configuration Debug
.\scripts\proxifyre.ps1 test traffic-telemetry -Configuration Debug
```

The driver-free modes do not require Administrator privileges. They include
packet builders, packet parsing, UU patch/config validation, structured
logging, UI view models, secure telemetry transport, and the module control
plane. They do not prove real driver operation or live UI/relay integration.
`packet-selftest` additionally loads the deployed `WinDivert.dll` through the
relay's own native loader and checks its Win32 exports, but it never calls
`WinDivertOpen`: a passing load proves the DLL and path query work, not that
the signed driver starts. `module-selftest` runs the authorization, dispatch,
and lifecycle-gate paths against a faked relay engine; it does not inject into
a process.

`host-selftest` drives a faked handle broker and a faked command transport, so
it verifies host policy rather than real injection: the RUN handle-ownership
matrix, target ranking, heartbeat thresholds and reconnection, event decoding,
and the message-client dispose path. Real injection still requires
Administrator privileges and the signed WinDivert driver.

`ui-selftest` runs two stages on one STA thread. The first exercises the
driver-free view-model states and adapters with no dispatcher loop. The second
loads the real `App.xaml`, merges the console theme, constructs the real
`MainWindow` and instantiates every XAML control, then verifies the startup
failure reporter against a writable and an unwritable directory. It proves that
the shipped XAML resource graph parses and builds; it does not prove visual
acceptance, WinDivert operation, or an elevated launch.

`udp-selftest` exits with code `2` and a `BLOCKED:` message when an ordinary
loopback UDP datagram cannot be delivered before the relay is started. Run
`test udp-loopback-probe` to separate that environment condition from a relay
defect: it uses plain sockets only, prints `sent`/`polled`/`available`/`drained`
for every attempt, and returns `2` when no attempt delivered its datagram. A
`BLOCKED` result means the UDP relay was not exercised, so it is neither a pass
nor a regression. Packet-capture, WFP, NDIS, or security-product filtering can
cause it, and closing that condition is the operator's decision, not something
ProxiFyre changes on its own.

```powershell
.\scripts\proxifyre.ps1 build -Configuration Debug
.\scripts\proxifyre.ps1 test tcp -Configuration Debug
.\scripts\proxifyre.ps1 test udp -Configuration Debug
.\scripts\proxifyre.ps1 test windivert-probe -Configuration Debug
.\scripts\proxifyre.ps1 test windivert-tcp-probe -Configuration Debug
.\scripts\proxifyre.ps1 test windivert-bypass-probe -Configuration Debug
```

These integration modes require Windows, Administrator privileges for the
WinDivert driver, and a compatible security policy. TCP/UDP tests also need
the matching `ProxiFyre.exe`, `TrafficTestHost.exe`, and
`artifacts/native/<Debug|Release>/ProxiFyre.Module.dll`. UU runtime validation
additionally needs a running UU process with `local_proxy.dll` loaded and
sufficient inspection/patch access.

## Run

```powershell
.\scripts\proxifyre.ps1 ui
.\scripts\proxifyre.ps1 run -Config .\app-config.json
```

For a headless run already built as Debug:

```powershell
.\artifacts\bin\ProxiFyre\debug_win-x64\ProxiFyre.exe --run --config .\app-config.json --detailed
```

The CLI writes `proxifyre-core.log` beside the executable. Run elevated when
opening the driver directly. The elevated UI instead opens the NETWORK/FLOW
handles and duplicates them into the injected process, so the target process
does not itself need elevation.

### Startup failures

`Program.Main` catches any exception that escapes startup, including the
`App.InitializeComponent` resource merge and the first `MainWindow`
construction. It reports the startup stage, exception type, and message in a
dialog, and appends one JSON line with the full exception text to
`logs/startup-errors.log` beside the executable. If that directory cannot be
written, it falls back to `%TEMP%\ProxiFyre\startup-errors.log` and names the
fallback path in the dialog. A silent exit with no dialog therefore now
indicates a failure before managed startup, such as a missing runtime or a
blocked elevation prompt, rather than an unreported XAML fault.
