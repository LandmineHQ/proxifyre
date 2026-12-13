# ProxiFyre Repository Map

This document is the source of truth for the current architecture, runtime
flows, file ownership, protocols, build commands, and limitations.

## System Summary

ProxiFyre is a Windows-only .NET 10 WPF, NativeAOT, and WinDivert traffic
relay. The production data plane is WinDivert-only; WinpkFilter/NDISRD and the
previous custom WFP callout driver have been removed.

The relay uses two WinDivert layers:

- `WINDIVERT_LAYER_NETWORK` captures outbound TCP/UDP packets and injects
  modified or synthetic IPv4/IPv6 packets.
- `WINDIVERT_LAYER_FLOW` provides process ownership for established flows.
  `GetExtendedTcpTable` and `GetExtendedUdpTable` are the fallback for the
  initial SYN or first UDP datagram, where a flow event may not exist yet.

WinDivert's official `WinDivert.dll` and digitally signed `WinDivert64.sys`
are deployed as native assets. Their SHA-256 values are pinned to the official
2.2.2 package. ProxiFyre does not enable test signing and never patches,
resigns, or replaces the driver.

## Projects

| Project | Output | Responsibility |
| --- | --- | --- |
| `src/ProxiFyre/ProxiFyre.csproj` | WPF application and CLI | UI, configuration, module injection, WinDivert relay, telemetry, UU runtime patch integration. Hosts the shared module control plane under `src/ProxiFyre/ModuleLoading/Control/`. |
| `src/ProxiFyre.Module/ProxiFyre.Module.csproj` | NativeAOT shared DLL | Injected relay host and linked relay/runtime sources. The control plane is not duplicated here: it is compiled into `ProxiFyre.dll` and linked into the module by source path. |
| `src/ProxiFyre.Probe/ProxiFyre.Probe.csproj` | Diagnostic NativeAOT DLL | Investigation-only API hook probe. |
| `src/TrafficTest/TrafficTest.csproj` | Console diagnostics | Packet, UDP relay, process, telemetry, and environment diagnostics. |
| `src/TrafficTestHost/TrafficTestHost.csproj` | Minimal WPF host | Injection target for runtime diagnostics. |

`src/Shared` is linked into multiple projects. It is not a standalone assembly.

## High-Level Architecture

```text
application TCP SYN
  -> WinDivert NETWORK outbound capture
  -> process attribution (FLOW + IP Helper fallback)
  -> TcpDirectRelay user-space TCP state machine
  -> real remote TCP socket
  -> synthetic TCP segment injected inbound through WinDivert

application UDP datagram
  -> WinDivert NETWORK outbound capture
  -> process attribution
  -> UdpDirectRelay pinned outbound UDP socket
  -> real remote UDP response
  -> synthetic IPv4/IPv6 UDP packet injected inbound through WinDivert
```

## UI And Operator Console

The WPF shell is a light technical console with left-rail navigation, flat
panel surfaces, and explicit status colors. The page instances stay alive: Overview,
Connections, Application Rules, Logs, Diagnostics, and Settings (`Ctrl+1`
through `Ctrl+6`). Navigation does not recreate a page or intentionally reset
its filters, selection, or scroll state. `Ctrl+F` focuses search where the
current page supports it; `F5` refreshes the current page.

| Path | Responsibility |
| --- | --- |
| `src/ProxiFyre/UI/MainTabs.xaml(.cs)` | Six-page navigation, retained page hosts, keyboard accelerators, and traffic status. `RuleEntry` forwards the single rule entry bar hosted on the Application Rules page. |
| `src/ProxiFyre/UI/RuleEntryBar.xaml(.cs)` | Module target process name and custom rule entry (typed value, executable picker, directory picker). It lives inside the Application Rules page; the window reads it through `MainTabs.RuleEntry` rather than hosting a second copy. |
| `src/ProxiFyre/UI/DashboardView.xaml(.cs)` | Relay controls, lifecycle state, session summary, and recent alerts. |
| `src/ProxiFyre/UI/RelayControlViewModel.cs` | `Idle`, `Validating`, `Injecting`, `Starting`, `Running`, `Stopping`, `Faulted`, and `Canceled` state machine. |
| `src/ProxiFyre/UI/SessionOverviewViewModel.cs` | Overview projection of relay, rule, traffic, and log state. |
| `src/ProxiFyre/UI/ConnectionsView.xaml(.cs)` | Connection table, selected-row details, copy commands, and keyboard interaction. |
| `src/ProxiFyre/UI/ConnectionsViewModel.cs` | All/Relayed/Passed/TCP/UDP/Live filters, text search, selected-row projection, and view-only pause. |
| `src/ProxiFyre/UI/ConnectionTelemetryStore.cs` | Full/upsert/remove ingestion, epoch changes, mutable rows, typed summaries, summary-sequence rejection, and stale detection. |
| `src/ProxiFyre/UI/TrafficSummaryViewModel.cs` | Read-only status-bar projection over `ConnectionTelemetryStore`; the same summary the overview and Connections page read. |
| `src/ProxiFyre/UI/LogsTab.xaml(.cs)` and `LogsViewModel.cs` | Structured log projection, level/category/search filters, bounded display, and clipboard actions. |
| `src/ProxiFyre/UI/DiagnosticsView.xaml(.cs)` and `DiagnosticsViewModel.cs` | WinDivert diagnostic presentation, plain-text clipboard report, and JSON file export. |
| `src/ProxiFyre/UI/SettingsTab.xaml(.cs)` | Detailed logging and UU runtime-patch settings. |

The composition root registers the Overview start/stop delegates and routes
connection batches and aggregate summaries from `TrafficTelemetryServer` to
the store, so the Overview, Connections page, and status bar project one
traffic state. Its structured
log writer and `LogsViewModel` expose typed level/category/source/detail fields
to the page projection. `RelayControlViewModel` enforces the lifecycle
and rejects re-entrant operations. Start phases advance through validation,
injection, and module start. Cancel is accepted only before `Starting`; once
`RUN` has been issued, brokered handles may already have been consumed and
cancellation is not claimed. Connection selection supports row copy (`Ctrl+C`)
and clearing selection (`Esc`). Pausing Connections freezes the projected view
while its store continues ingesting batches. Log auto-scroll only controls
scrolling; it does not stop log reception.

## Structured Logging

`src/ProxiFyre/Logging/LogEntry.cs` defines `LogRecord`, its
`Trace`/`Debug`/`Info`/`Warn`/`Error` levels, category tokens, source, message,
and optional multiline detail. The file representation includes timestamp,
level, category, and message. `Source` is preserved in the record and is used
for UI display (falling back to category), but is not a separate field in the
file line.

`src/ProxiFyre/Logging/CoreLogger.cs` owns a bounded 8192-record channel and a
single asynchronous file writer. Disk I/O is off packet/socket/UI callers;
saturation drops records instead of blocking them and emits a later WARN
summary. The drop count is consumed by that summary, so it is not a lifetime
counter. The normal log path is `proxifyre-core.log`; rotation is triggered
after the file reaches 8 MiB and retains `.1`, `.2`, and `.3` archives.

Logging is best effort, not a durability or observability guarantee. Sink
errors are exposed through `SinkError` and best-effort stderr/debug output.
An unavailable or failed sink means the corresponding records are not in that
file; `TryCreate` can deliberately continue without a file logger. Shutdown
allows the drain task at most three seconds and reports a timeout that may
leave records unwritten.

The module uses `CoreLogger` for its file sink and emits corresponding relay
records through the authenticated log event path. Routine relay messages are
rate-limited to one synchronous control-channel notification per second, while
WARN/ERROR are forwarded without that throttle. The UI log projection is not
proof of file persistence. Additional packet-level detail remains controlled by
`detailed`, and high-frequency telemetry is kept out of log files.

## Runtime Flows

### Startup

1. `Program.Main` starts the WPF UI or CLI. Its top-level `catch` hands any
   escaped exception to `Logging/StartupFailureReporter.cs`, which labels the
   stage (`ui.startup`, `ui.elevated-startup`, or `cli`), shows a dialog, and
   appends one JSON line with the full exception to `logs/startup-errors.log`
   beside the executable. An unwritable directory falls back to
   `%TEMP%\ProxiFyre\startup-errors.log`. This covers `App.InitializeComponent`
   resource merges and the first `MainWindow` construction; a silent exit
   therefore points to a failure before managed startup rather than an
   unreported XAML fault.
2. The UI injects `ProxiFyre.Module.dll` into the target core process.
3. `AotModuleController` publishes `WinDivert.dll` and `WinDivert64.sys` next
   to the hashed runtime module DLL and passes that native directory in the
   module command.
4. The elevated UI opens the WinDivert NETWORK/FLOW handles and duplicates them
   into the target process. This avoids requiring the game/core process itself
   to run elevated.
5. `RelayService.Start` creates `WinDivertPacketRouter`.
6. The router receives the NETWORK handle with filter
   `outbound and !loopback and (tcp or udp)` and `FRAGMENTS` enabled.
7. A separate FLOW handle captures `ESTABLISHED` and `DELETED` events, filtered
   in the kernel to `outbound and !loopback and (protocol == 6 or protocol == 17)
   and (event == ESTABLISHED or event == DELETED)`. The narrow filter keeps
   inbound, loopback, and ICMP flow events out of the user-mode queue entirely.
   Failure to open the flow handle degrades to process-table attribution.
8. `TcpDirectRelay` and `WinDivertUdpRelay` start their bounded state, sharing
   a `ConnectionRegistry` with the telemetry publisher.

Capture-layer ownership is split so each file has one job:

| File | Responsibility |
| --- | --- |
| `Network/WinDivertProfile.cs` | The single source of truth for both kernel filters and the driver queue parameters. Callers never spell a filter literal. |
| `Network/WinDivertNative.cs` | P/Invoke declarations, DLL load and directory identity validation, filter compile/evaluate, receive/send, and parameter setting. No policy. |
| `Network/WinDivertRuntimeInspector.cs` | Read-only diagnostics reporting (hashes, service state, load failure reports). |
| `Network/WinDivertAddress.cs` | The 80-byte `WINDIVERT_ADDRESS` union: flag bits, NETWORK and FLOW field accessors, and the driver's flow address encoding. |
| `Network/WinDivertFlowTracker.cs` | FLOW event cache of `5-tuple -> owning pid`, over a sniff/receive-only FLOW handle (brokered in module mode without in-process reopen), with endpoint-id-scoped removal and a stale sweep at the cap. |
| `Network/FlowProcessAttributor.cs` | The one place that decides `Matched` / `RelayProcess` / `Unavailable` for a captured packet, FLOW first then the Windows owner table. |
| `Network/SocketInterfacePinning.cs` | `IP_UNICAST_IF` / `IPV6_UNICAST_IF` application for a captured interface index. |
| `PacketFiltering/PacketView.cs` | Allocation-free parse of a captured frame, including the IPv6 extension-header chain, with a `PacketParseStatus` outcome. |
| `PacketFiltering/CapturedPacketInfo.cs` | One per-packet snapshot of every field the router and relays need, extracted once. |
| `Network/WinDivertPacketBuilder.cs` | Checksum-correct IPv4/IPv6 TCP, UDP, and ICMP construction, including fragmentation and path-MTU errors. |
| `Network/WinDivertPacketInjector.cs` | Reinjection of built packets with the correct inbound address flags and checksum bits. |
| `Network/WinDivertHandleBroker.cs` | Duplication of the elevated NETWORK/FLOW handles into the injected target. |

### TCP

1. The NETWORK loop parses an outbound IPv4/IPv6 TCP packet once into a
   `CapturedPacketInfo`; the router never re-reads the frame for a second field.
2. Relay-owned endpoints and tuples are excluded first. A packet the relay itself
   sent must not be attributed to an application rule, and checking this before
   the process lookup keeps the relay's own traffic off the warning path.
3. Existing relay connections are matched by the four-tuple and processed
   without a new process lookup, but the owner process is revalidated so a
   recycled pid cannot keep a stale connection alive.
4. For a new SYN, `FlowProcessAttributor` resolves the owner and the router
   checks the configured app patterns. A `RelayProcess` result is silent; an
   `Unavailable` result is a rate-limited `WARN`; only `Matched` proceeds.
5. A matching SYN is dropped from the normal stack and registered with
   `TcpDirectRelay`, which carries the client MSS from the captured SYN so the
   injected SYN-ACK advertises a value the peer can actually use.
6. `TcpDirectRelay` connects a real remote socket, owns sequence/window state in
   64-bit space (so a sequence that crosses the 32-bit boundary is not
   rewritten), and forwards client payload.
7. Synthetic SYN-ACK, ACK, data, FIN, and RST segments are built by
   `WinDivertPacketBuilder` and injected as inbound packets. A pure ACK that
   advances nothing is absorbed rather than answered, so the injected packet
   count does not double.
8. Relay-owned outbound sockets are excluded by process identity and/or
   registered tuple, preventing recursion.

The initial TCP path is a packet-level state machine. It intentionally does not
use a local loopback listener. `Relay/TcpDirectRelay.cs` owns the flow table and
registration API; `Relay/TcpRelayConnection.cs` owns one connection's state
machine.

### UDP

1. The NETWORK loop parses an outbound IPv4/IPv6 UDP datagram into a
   `CapturedPacketInfo`.
2. Broadcast and multicast destinations pass through, and relay-owned local
   endpoints are excluded before pass-through caching and process attribution.
3. The owner is resolved by `FlowProcessAttributor`: the FLOW cache first, then
   the Windows UDP table including an IPv4-to-`[::]` dual-stack fallback for a
   socket bound to `::`. A `RelayProcess` result passes through without caching;
   an `Unavailable` result is a rate-limited `WARN` behind a short pass-through
   cache.
4. `WinDivertUdpRelay` creates an `UdpRelayKey` and delegates to
   `UdpDirectRelay`.
5. `UdpDirectRelay` keeps one outbound socket per local endpoint, pins the
   captured interface index, and preserves the external source port across
   remote destinations. An IPv6 socket is created with `DualMode = false`, so a
   captured IPv6 flow cannot silently leave over an IPv4 route.
6. The first datagram of a new session is sent synchronously before WinDivert
   consumes the original packet; later datagrams use the bounded send queue.
7. A remote response is accepted from any remote address and port while the
   client session remains valid, then injected back as a checksum-correct
   IPv4/IPv6 UDP packet. This is an open-policy, public-network-like behavior;
   client endpoint, process identity, adapter/interface, and generation checks
   remain enforced.
8. The original outbound datagram is dropped only after a successful relay
   send or queued submission; failures pass the original packet through.

`Relay/UdpDirectRelay.cs` owns the target table, socket creation, and the
telemetry lease; `Relay/UdpRelaySocket.cs` owns one shared per-client-endpoint
socket, its bounded send queue, and response acceptance.

### DNS Fake-IP

When `enableFakeIpWhitelist` is enabled, matching DNS queries are handled by
`WinDivertDnsSpoofHandler`. The synthetic response is injected through the same
WinDivert inbound path as ordinary UDP responses.

### Configuration Reload

`RelayService` watches `app-config.json`, updates `DynamicAppConfiguration`,
and calls `WinDivertPacketRouter.ApplyConfiguration`. Existing TCP connections
and UDP targets whose process no longer matches are removed. The `detailed`
setting is also applied to the running relay immediately; it defaults to
`false` and does not require a relay restart.

Exception-driven fallback paths emit `WARN` log records. This includes
process-table fallback, interface-resolution fallback, direct pass-through
recovery, outbound bind/interface retries, and response-ownership validation
failures.

### Connection Model And Telemetry

| Path | Responsibility |
| --- | --- |
| `src/Shared/ConnectionTelemetry.cs` | Shared connection/pass/statistics enums, immutable snapshot, registry delta, wire batch, and percent-encoded string codec. |
| `src/ProxiFyre/Relay/ConnectionRegistry.cs` | Thread-safe bounded row ownership, TCP/UDP/pass registration, state transitions, counters, expiry, and id/epoch assignment. |
| `src/ProxiFyre/Relay/TrafficCounter.cs` | Four cumulative TCP/UDP upload/download counters with atomic adds. No rate computation and no telemetry I/O on this path. |
| `src/ProxiFyre/Relay/TrafficRateSampler.cs` | Single-task monotonic sampling: baseline on the first sample, per-channel rates, and zero-interval/rollback handling. |
| `src/Shared/TrafficTelemetry.cs` | Versioned one-line envelope, summary/full/upsert/conn/remove frames, typed `TrafficSummaryMessage`, strict limits, and legacy-summary parsing. |
| `src/ProxiFyre/Network/TrafficTelemetryClient.cs` | Optional relay-side bounded async publisher with a latest-wins summary slot. This source is linked into the NativeAOT module from `src/ProxiFyre`, not duplicated under `src/ProxiFyre.Module`. |
| `src/ProxiFyre/Telemetry/TrafficTelemetryServer.cs` | Secured UI-side named-pipe server, per-client batch assembly, and typed summary delivery. |
| `src/ProxiFyre/UI/ConnectionTelemetryStore.cs` | UI projection that rejects old epochs and late summary sequences, resets on a new epoch, and preserves row identity for upserts. |
| `src/ProxiFyre/UI/TrafficSummaryViewModel.cs` | Status-bar projection of the same store the overview and Connections page consume. |

The wire revision is v2, while the pipe name remains
`ProxiFyre.Telemetry.v1` for compatibility. Each fresh connection sends a
summary and a full connection batch before subsequent summaries or deltas.
`full` replaces the epoch's set; `upsert` and `remove` apply incremental
changes. The UI ignores records from older epochs and clears the old table
when a newer epoch arrives. Legacy v1 summary lines remain readable but provide no connection
rows.

The registry defaults to 8192 entries. Live-idle entries expire after ten
minutes, pass entries after ten seconds, and closed rows are retained for 30
seconds. Ids are monotonic within a registry and not reused. A UDP generation
change creates a new lease row. Epochs are monotonic within one process, not a
global ordering across independently running relay processes. The server's
global `LastSequence`/`LastEpoch` diagnostics do not merge connection batches
across clients.

The relay does not block on telemetry. Its publisher queue holds 2048 frames.
Summaries are overwriteable state: a summary waiting behind connection frames
is replaced by the newest sample, so a slow reader sees current totals instead
of a backlog. Under overflow the publisher drops an old delta and marks the
connection set as needing a full snapshot; full frames are dropped last. The
absence of the UI server, a full queue, or a dropped frame can leave the UI
stale or incomplete and must not be interpreted as an empty registry. The UI
marks telemetry stale after six seconds without any accepted summary or batch,
including a session with zero connection rows. The server accepts at most eight
clients, fails closed if its DACL or medium-integrity label cannot be applied,
and enforces per-line, batch, removal, and string limits.

Byte counters are updated only on the forwarding path and only in memory. A
single sampler owns the previous totals and a monotonic `TimeProvider`
timestamp; the first sample establishes the baseline with zero rates, and a
zero/backwards interval or a counter rollback yields zero instead of a negative
or unbounded rate. Rates describe relay socket payload bytes: they exclude
direct-pass traffic and do not include original IP/TCP headers.

TCP byte counters are exact for the individual relay connection. UDP rows
represent leases, not TCP-like streams; one outbound socket can serve multiple
remote targets. The registry therefore counts UDP packets but leaves UDP byte
totals unattributed (`SharedSocketAggregateUnknown`) instead of claiming exact
per-remote bytes. Pass-through byte totals are likewise unknown and are not
measured by the registry. A displayed zero in an unattributed field is not
evidence that no traffic occurred.

`PassReason` records why a packet or flow retained its normal operating-system
path: `RuleNotMatched`, `RelayProcessExcluded`, `BroadcastMulticast`,
`NonInitialTcp`, `OwnerUnavailable`, `ProcessIdentityUnavailable`,
`InterfaceUnavailable`, `RelayCapacity`, `QueueSaturated`, `SendFailed`, or
`Unspecified`. Direct pass is a disposition, not a successful relay outcome or
an invented byte total.

## Control Channel

The injected module accepts `ATTACH`, `RUN`, `RELOAD`, `STOP`, `PING`, and
`HEARTBEAT`. Every command must carry the per-session token. The first
authenticated controller must be a same-session `ProxiFyre.exe` or diagnostic
`TrafficTest.exe` window. A replacement controller may take over only after
the previous reply window/process is no longer alive. Module events remain
token-bound.

Command responses distinguish accepted, rejected, retry-later, and
already-running outcomes. In particular, `RUN` timeout is treated as unknown:
brokered WinDivert handles are retained rather than closed when the target may
already have consumed them.

### Host Orchestration

The UI process drives the injected module through a façade and a set of
single-purpose services. These types compile into `ProxiFyre.dll` only;
`ProxiFyre.Module.csproj` links `ModuleLoading/Control/` and never links
`ModuleLoading/Host/`, so the NativeAOT module cannot accidentally take a
reference on UI-side policy.

| Path | Responsibility |
| --- | --- |
| `src/ProxiFyre/ModuleLoading/AotModuleController.cs` | Orchestration façade only. Owns the start sequence (validate → resolve target → stage runtime → inject → `RUN`) and the operation gate that serializes start, attach, reload, stop, and dispose. Holds no P/Invoke, timer, file I/O, or handle arithmetic. |
| `src/ProxiFyre/ModuleLoading/Host/ModuleHostContracts.cs` | `ModuleHostCommandContext`, `IModuleCommandTransport`, `IModuleHandleBroker`, `ModuleHostSnapshot`, and the `1460` constant. `WinDivertModuleHandleBroker` is the only host type that opens driver handles. |
| `src/ProxiFyre/ModuleLoading/Host/ModuleHostConnection.cs` | Single lock over target, module window, relay-running, and heartbeat counters. `ApplyEvent` changes only what an event explicitly carries, so a `Stopping` or `Faulted` snapshot cannot reset a heartbeat that already failed. |
| `src/ProxiFyre/ModuleLoading/Host/ModuleCommandChannel.cs` | Payload assembly plus the `ModuleMessageClient` adapter. Every frame carries the same session token, reply window, config path, and log path. |
| `src/ProxiFyre/ModuleLoading/Host/ModuleRunCommandService.cs` | The `RUN` handle-ownership matrix: accepted transfers the handle pair, already-running / rejected / retry-later / transport failure close it, and a `1460` timeout retains it. |
| `src/ProxiFyre/ModuleLoading/Host/ModuleHostHeartbeatMonitor.cs` | 2 s schedule, 1 s send timeout, relocate-and-retry once, one latched `lost` after two failed rounds, and a dropped target when the process exits. |
| `src/ProxiFyre/ModuleLoading/Host/ModuleRuntimePublisher.cs` | Content-addressed runtime staging with pinned SHA-256 verification on source and destination, plus rate-limited cleanup warnings. |
| `src/ProxiFyre/ModuleLoading/Host/ModuleTargetLocator.cs` | Module-window discovery, hook-window enumeration and ranking inputs, thread enumeration, and target wakeups. |
| `src/ProxiFyre/ModuleLoading/Host/ModuleTargetSelector.cs` | Ranked target choice: visible window, then hidden, then low-priority, then bare thread, then none; ties break by process id and a non-minimum choice is logged. |
| `src/ProxiFyre/ModuleLoading/Host/ModuleInjectionPipeline.cs` | `WH_GETMESSAGE` injection with a `CreateRemoteThread` fallback, and the single owner of every hook handle it creates. |

`src/ProxiFyre/ModuleLoading/ModuleMessageClient.cs` stays the Win32 transport:
STA reply window, `WM_COPYDATA`, UIPI filter, event decoding, and a bounded
close path that posts instead of sending when the dispose call comes from
another thread.

### AOT Control Pipeline

The injected module no longer keeps transport, authorization, relay lifetime,
and logging in one static class. Each layer has one responsibility:

| Path | Responsibility |
| --- | --- |
| `src/ProxiFyre.Module/ModuleExports.cs` | Export entry points only: `ProxiFyre_GetMsgProc` and the module initializer both forward to `ModuleHost.EnsureStarted()`. |
| `src/ProxiFyre.Module/Control/ModuleHost.cs` | Composition root: owns the STA message thread, wires every layer once, and bounds shutdown. |
| `src/ProxiFyre.Module/Control/ModuleControlWindow.cs` | Win32 transport adapter: creates the hidden window, validates `WM_COPYDATA` payload bounds, and marshals the integer answer back. Decides nothing about authorization or relay state. |
| `src/ProxiFyre.Module/Control/ModuleWindowInterop.cs` | All P/Invoke declarations and `COPYDATASTRUCT`/`MSG` layouts in one place. |
| `src/ProxiFyre/ModuleLoading/Control/ModuleCommandDispatcher.cs` | Decodes one frame, authorizes it, then routes `ATTACH`/`RUN`/`RELOAD`/`STOP`/`PING`/`HEARTBEAT`. |
| `src/ProxiFyre/ModuleLoading/Control/ModuleSessionAuthorizer.cs` | Owns the session token, the reply window, and the heartbeat timestamp. Authorization and reply binding happen under one lock, so a rejected frame cannot redirect events. |
| `src/ProxiFyre/ModuleLoading/Control/ModuleRelaySession.cs` | Owns exactly one relay generation and the lifecycle gate. |
| `src/ProxiFyre.Module/Control/RelayGeneration.cs` | Pairs one `RelayService` with the telemetry client created for that same generation. |
| `src/ProxiFyre/ModuleLoading/Control/ModuleLogRouter.cs` | Single owner of the module file sink and of the rate-limited UI event mirror. |
| `src/ProxiFyre/ModuleLoading/Control/ModuleEventBroker.cs` | Late-bound event transport, attached once the control window exists. |
| `src/ProxiFyre/ModuleLoading/Control/ModuleHeartbeatMonitor.cs` | Requests a stop after the controller has been silent past the timeout. |

The lifecycle gate is owned by exactly one party at a time. `RUN` and `RELOAD`
acquire it with a zero timeout and release it themselves, so a `WM_COPYDATA`
send is never blocked while a previous generation disposes; the caller sees
`RetryLater` instead. A `STOP` is different: the caller detaches the generation
and transfers gate ownership to the background stop task, which releases the
gate in its own `finally` after the engine and its telemetry client are gone.
That is why "stop accepted, then retry `RUN`" is a real state transition rather
than a permanent lock, and why an accepted `STOP` is not evidence that the
relay has finished stopping.

## UU Runtime Patch

The WPF UI can patch seven flow-policy functions in the loaded
`local_proxy.dll` without changing the installed file or its Authenticode
content. The patch preserves the process-eligibility layer (`[proxy-acl]`
game/name/publisher/signature checks) and `driver_tcp_sync_whitelist`, and
only neutralizes the flow-level process-domain, destination, ban-list, browser
QUIC, and UDP destination/port rejection checks.

Patch profiles live in `src/Shared/UuPatchProfiles.json`. The maintained
`uu-5247` profile pins the original and patched DLL SHA256 values and provides
an exact-hash fast path. Every target also has a unique executable-code
signature; `5248` resolves the same seven RVAs through those signatures.
Profile and function details are documented in `docs/UU_ACCELERATOR.md`.

The runtime patcher validates the complete profile before suspending UU,
checks the live original or patched bytes, changes page protection, writes the
replacement stubs, flushes the instruction cache, restores protection, and
resumes the process. Unknown or ambiguous signatures fail closed. UU patching
is independent of the WinDivert relay data plane.

## WinDivert Runtime

| Path | Responsibility |
| --- | --- |
| `src/ProxiFyre/Network/WinDivertProfile.cs` | Single source of truth for the NETWORK/FLOW kernel filters and driver queue parameters. |
| `src/ProxiFyre/Network/WinDivertNative.cs` | Thin Cdecl P/Invoke layer, safe handles, filter compile/evaluate, queue parameters, native DLL resolution. |
| `src/ProxiFyre/Network/WinDivertAddress.cs` | Exact 80-byte `WINDIVERT_ADDRESS` layout, layer/event bit masks, and the driver's FLOW address encoding. |
| `src/ProxiFyre/Network/WinDivertPacketRouter.cs` | NETWORK receive loop, bounded single-consumer packet processing queue, classification, pass-through, and lifecycle. |
| `src/ProxiFyre/Network/WinDivertFlowTracker.cs` | FLOW-layer PID association, endpoint-id-scoped removal, and stale-flow cleanup. |
| `src/ProxiFyre/Network/FlowProcessAttributor.cs` | Single decision point for `Matched` / `RelayProcess` / `Unavailable` attribution, FLOW then owner table. |
| `src/ProxiFyre/Network/SocketInterfacePinning.cs` | `IP_UNICAST_IF` / `IPV6_UNICAST_IF` application for a captured interface index. |
| `src/ProxiFyre/Network/WinDivertPacketBuilder.cs` | Checksum-correct IPv4/IPv6 TCP, UDP, and ICMP construction, including fragmentation and path-MTU errors. |
| `src/ProxiFyre/Network/WinDivertPacketInjector.cs` | Inbound packet injection and interface resolution. |
| `src/ProxiFyre/Network/WinDivertHandleBroker.cs` | Duplication of the elevated NETWORK/FLOW handles into the injected target. |
| `src/ProxiFyre/Network/WinDivertUdpRelay.cs` | UDP capture-to-`UdpDirectRelay` adapter. |
| `src/ProxiFyre/Network/WinDivertDnsSpoofHandler.cs` | Optional fake-IP DNS interception. |
| `src/ProxiFyre/PacketFiltering/PacketView.cs` | Allocation-free frame parse, IPv6 extension-header chain, and `PacketParseStatus` classification. |
| `src/ProxiFyre/PacketFiltering/CapturedPacketInfo.cs` | One per-packet snapshot of every field the router and relays need. |
| `src/ProxiFyre/Relay/TcpDirectRelay.cs` | Transparent user-space TCP flow table and remote socket I/O. |
| `src/ProxiFyre/Relay/TcpRelayConnection.cs` | One TCP connection's sequence/window state machine. |
| `src/ProxiFyre/Relay/UdpDirectRelay.cs` | Bounded UDP target table, socket creation, interface pinning, and telemetry leases. |
| `src/ProxiFyre/Relay/UdpRelaySocket.cs` | One shared per-client-endpoint UDP socket: bounded send queue and open-policy response acceptance. |
| `src/ProxiFyre/Relay/RelayService.cs` | Relay lifecycle, shared connection registry, configuration reload, telemetry publication, fault recording, and task supervision. |
| `src/ProxiFyre/Process/ProcessLookup.cs` | Windows TCP/UDP owner lookup and process metadata cache. |
| `src/ProxiFyre/Network/WinDivertRuntimeDiagnostics.cs` | Structured asset/hash/service/open-probe checks, plain-text and JSON reports, and Win32 remediation mapping. |
| `src/ProxiFyre/Network/WinDivertRuntimeInspector.cs` | Read-only inspector used by the DLL loader to build load-failure reports. |
| `src/ProxiFyre/Network/WinDivertServiceDiagnostics.cs` | Read-only SCM query of `windivert` state and ImagePath. |
| `src/ProxiFyre/Cli.cs` | Headless relay and `--diagnose-windivert` CLI. |

`WinDivert.dll` and `WinDivert64.sys` are copied from the official
`Native.WinDivert` 2.2.2 NuGet package. `WinDivert-LICENSE.txt` contains the
required third-party license text. Their SHA-256 hashes are pinned before the
driver or userspace DLL is loaded. UI staging verifies the source, temporary
copy, and final destination. The module itself is staged under
`runtime/<Debug|Release>` as `ProxiFyre.Module.<SHA256>.dll`.
A native-directory length of 248 characters or more fails the diagnostic's
asset-directory check; use a shorter installation path instead of weakening
validation. The official signed driver is never patched, resigned, or replaced. UU process-memory patching is a
separate operation and never modifies WinDivert assets.

## Build And Validation

```powershell
.\scripts\proxifyre.ps1 build
.\scripts\proxifyre.ps1 build -Configuration Release
.\scripts\proxifyre.ps1 package -Configuration Release
.\scripts\proxifyre.ps1 ui
.\scripts\proxifyre.ps1 run -Config .\app-config.json
.\scripts\proxifyre.ps1 test packet-selftest
.\scripts\proxifyre.ps1 test module-selftest
.\scripts\proxifyre.ps1 test host-selftest
.\scripts\proxifyre.ps1 test tcp-selftest
.\scripts\proxifyre.ps1 test udp-selftest
.\scripts\proxifyre.ps1 test udp-loopback-probe
.\scripts\proxifyre.ps1 test windivert-probe
.\scripts\proxifyre.ps1 test windivert-tcp-probe
.\scripts\proxifyre.ps1 test windivert-bypass-probe
.\scripts\proxifyre.ps1 test <tcp|udp|uu|steam|traffic-telemetry|ui-selftest|module-selftest|host-selftest> [-Detailed]
.\scripts\proxifyre.ps1 module-publish
.\scripts\proxifyre.ps1 clean
```

**The test command does not build or refresh binaries. Run
`.\scripts\proxifyre.ps1 build -Configuration <Debug|Release>` first, using the
same configuration for testing.** It directly invokes
`artifacts/bin/TrafficTest/<debug|release>_win-x64/TrafficTest.exe`; stale
artifacts remain stale after source edits. TCP/UDP diagnostics additionally
require the matching UI executable, NativeAOT module, and `TrafficTestHost`.

`packet-selftest`,
`tcp-selftest`, `udp-selftest`, `ui-selftest`,
`connection-selftest`, `module-selftest`, `host-selftest`,
`udp-loopback-probe`, and
`traffic-telemetry` are
driver-free and do not require Administrator privileges. `packet-selftest`
also validates the UU patch catalog, UU configuration round-trip, logging,
interface diagnostics, that the deployed `WinDivert.dll` loads through the
relay's own native loader with the expected Win32 exports, the four-argument
`WinDivertHelperEvalFilter` ABI by evaluating the shipped filters against real
and synthesized addresses, the NETWORK/FLOW address encodings, every
`PacketParseStatus` outcome (IPv4 fragment/ICMP/truncation, IPv6
extension-header chain/fragment/ICMPv6), broadcast and multicast detection,
per-family effective TCP MSS, IPv4/IPv6 path-MTU error construction, address
normalization including scope-id stripping and IPv4-mapped IPv6, the
dual-stack UDP owner-table fallback, and the FLOW tracker's endpoint-id-scoped
removal. It never calls `WinDivertOpen`, so loading the DLL is not proof that
the signed driver starts. `ui-selftest`
runs two stages on one STA thread: view-model state and adapters with no
WPF dispatcher, then the real `App.xaml` theme merge, a real `MainWindow`
construction, an instantiation of every XAML control, and the startup failure
reporter against a writable and an unwritable directory. It proves the shipped
XAML resource graph parses and builds; it is not visual acceptance, driver
operation, or an elevated launch. `host-selftest` uses a faked handle broker
and command transport, so it
proves the RUN handle policy, target ranking, heartbeat thresholds, and event
decoding without opening a driver handle or injecting into a process. The
telemetry diagnostic covers secured pipe setup, full snapshots,
deltas/removals, epochs, Unicode, malformed frames, reconnection, bounded
clients, disposal, and operation without a server; it is not an end-to-end
relay test. `connection-selftest` verifies connection ids, epoch/generation
handling, caps, TTL and delta draining. `module-selftest` verifies session
authorization, command dispatch, `RUN`/`STOP`/`RELOAD`/`ATTACH` phase reporting,
lifecycle-gate handoff, and log routing with a faked relay engine, so it covers
the control plane but not a live injection. `ui-selftest` also covers the relay
control state machine, including an unknown `RUN` outcome and reentry.

`udp-selftest` exits with code `2` and a `BLOCKED:` message when a plain
loopback UDP datagram cannot be delivered before the relay starts; the relay
behavior is then unverified rather than passing. `udp-loopback-probe` uses
ordinary sockets only and prints `sent`/`polled`/`available`/`drained` per
attempt, which separates an environment-wide drop from a relay defect. Do not
treat either result as proof of live capture or injection.

Runtime TCP/UDP relay diagnostics require Windows, Administrator privileges,
and a compatible WinDivert driver/loading policy. `traffic-telemetry` does not
test real packet attribution or injection. UU runtime validation requires UU
with `local_proxy.dll` loaded and sufficient access rights.

`package` consumes the Release build output and delegates to
`scripts/package-release.ps1`. That script owns the production file allowlist,
native hash/signature checks, exact archive-content validation, manifest/app
version consistency, cross-artifact product-version consistency, and creation
of `release/proxifyre-win-x64.zip`.

## Diagnostics

| Mode | Purpose |
| --- | --- |
| `tcp` | End-to-end relay diagnostic using the injected WPF host and `curl.exe`. |
| `udp` | End-to-end UDP relay diagnostic using STUN, with optional multi-flow latency sampling. |
| `traffic-telemetry` | Named-pipe telemetry verification without a driver. |
| `packet-selftest` | Packet parser, WinDivert layout, packet builders, FLOW/NETWORK filter ABI and address encodings, IPv4/IPv6 parse statuses and MSS, address normalization and dual-stack owner fallback, FLOW endpoint lifecycle, UU/detailed config round-trips, WARN logging, interface diagnostics, and a real load of the shipped `WinDivert.dll` through the relay path including its `GetModuleFileNameW` export. No driver handle is opened. |
| `tcp-selftest` | Driver-free TCP handshake, payload, ACK, retransmission, close, cleanup, sequence wraparound, pure-ACK absorption, and IPv6 relay behavior. |
| `udp-selftest` | Driver-free UDP session behavior, source rejection, pinning, reload cleanup, relay-owned local-endpoint reporting, `ConnectionRegistry` accounting, and IPv6 relay behavior. |
| `udp-loopback-probe` | Plain-socket loopback UDP delivery probe; `2` means the environment blocked delivery. |
| `connection-selftest` | Driver-free connection registry: ids, epochs/generations, caps, TTL, and delta draining. |
| `module-selftest` | Driver-free module control plane: authentication, command dispatch, `RUN`/`STOP`/`RELOAD`/`ATTACH` phases, lifecycle-gate handoff, and log routing. |
| `host-selftest` | Driver-free host orchestration: command framing, `RUN` brokered-handle ownership, target ranking, heartbeat thresholds and reconnection, event decoding, and message-client disposal. Uses a faked broker and transport, so it does not inject. |
| `ui-selftest` | Driver-free relay state machine, connection store adapters, log projection, overview, real `App.xaml` theme merge, real `MainWindow` and every XAML control on an STA thread, and startup failure reporting. |
| `windivert-probe` | Opens the signed WinDivert NETWORK/FLOW handles and reports the driver version. |
| `windivert-tcp-probe` | Verifies synthetic SYN-ACK injection into a real socket without the full relay state machine. |
| `windivert-bypass-probe` | Verifies 50 non-target HTTP requests plus 20 sequentially retried STUN requests pass through while WinDivert is active. |

### WinDivert Diagnostic CLI

Run the diagnostic through the built executable, not as a wrapper `test` mode:

```powershell
.\artifacts\bin\ProxiFyre\debug_win-x64\ProxiFyre.exe --diagnose-windivert
.\artifacts\bin\ProxiFyre\debug_win-x64\ProxiFyre.exe --diagnose-windivert --no-open-probe --report .\windivert-report.txt --json .\windivert-diagnostic.json
```

- `--native-directory <path>` selects a directory containing `WinDivert.dll`
  and `WinDivert64.sys`. The default is the running executable's directory;
  once a native DLL has been loaded, the process cannot switch directories.
- `--report <path>` writes a plain-text report and `--json <path>` writes a
  JSON file. These are output paths, not stdout switches.
- By default `Inspect` loads the native DLL and tries NETWORK and FLOW opens.
  Those probes normally require elevation and may cause the official driver
  demand-start service to be created or loaded. A successful no-probe command
  does not establish that the driver opened or that a relay can run.
- `--no-open-probe` skips only handle opens. Asset hashes, service inspection,
  native loading, and the other checks still run.
- `WinDivertServiceDiagnostics.Inspect` only queries the `windivert` SCM state
  and ImagePath. It does not create, alter, start, or stop a service or edit
  the registry. Reporting an unwritable/unknown state is preferable to
  claiming that a black-box probe succeeded.
- The SCM `ImagePath` is normalized before any file check: surrounding quotes,
  trailing arguments, and the `\??\` or `\\?\` NT prefix are removed, so an
  existing driver is not reported as a missing file. `QueryServiceConfigW`
  field offsets are resolved at runtime instead of being hard-coded.
- `driver.service-foreign-instance` reports `Warn` when the running `windivert`
  service is bound to a `WinDivert64.sys` outside this package. WinDivert is a
  single machine-wide service, so another product that loaded the driver first
  keeps the service on its own copy. The check states the expected path and
  does not stop, replace, or resign that driver; the warning alone does not
  prove that the other product is intercepting traffic.
- The CLI returns `1` for any failed check or report-write error and `0` when
  no `Fail` was recorded. WARN/SKIP results and `--no-open-probe` must not be
  promoted into a verified-driver claim.

The Diagnostics page currently uses the no-open-probe inspection. Its
implemented exports are clipboard plain text and a user-selected JSON file.

## Known Limitations

- WinDivert `NETWORK` packets do not contain a process ID. PID attribution is
  necessarily a correlation step and can race with process termination.
- WinDivert 2.2 FLOW events do not expose the NETWORK layer interface index.
  Conflicting process owners for one five-tuple are marked ambiguous and fall
  back to the Windows owner table instead of guessing.
- The initial SYN or first UDP datagram falls back to the Windows owner table
  if a FLOW event is not available yet.
- Fragmented IP packets are captured with `FRAGMENTS` but currently pass
  through without relay reassembly; they are not silently split by the relay.
- UDP responses are intentionally accepted from arbitrary remote endpoints
  while the client session is active. This favors public-network compatibility
  over remote-endpoint allowlisting.
- WinDivert requires Administrator privileges to open the driver handle. The
  official driver is signed, but HVCI, Code Integrity policy, or EDR may still
  block it on a managed machine.
- The elevated UI must be able to duplicate the WinDivert handles into the
  target process. Protected processes or stricter process-access policy can
  still block this capability transfer.
- The duplicated handle gives the target process machine-wide outbound packet
  capture/injection capability. Only trusted target processes should be
  configured; full least-privilege isolation would require moving the data
  plane into a separate authenticated helper process.
- TCP and UDP response packets are synthetic. The relay does not preserve the
  remote server's original TCP options or IP TTL beyond protocol-correct
  values.
- The AOT module cannot migrate to a new process. Changing `coreProcessName`
  requires loading the module into the new target.
- UU runtime patching remains separate from the WinDivert relay data plane.
  Compatibility follows validated function signatures rather than the UU
  installation directory or the shared `9.9.9.99` file version.
- Structured logs are intentionally bounded and lossy under saturation or sink
  failure. A missing persistent logger is an unavailable sink, not successful
  black-box persistence.
- Telemetry is eventual and optional. Epoch changes and full snapshots rebuild
  state, but disconnects and queue drops mean the UI cannot guarantee a
  complete real-time connection census.
- UDP leases and direct-pass rows have unattributed byte counters; only
  relayed TCP claims exact per-connection byte totals.

## Release Contract

The Windows Release artifact remains `proxifyre-win-x64.zip`. Required runtime
entries are:

`ProxiFyre.exe`, `ProxiFyre.dll`, `ProxiFyre.deps.json`,
`ProxiFyre.runtimeconfig.json`, `ProxiFyre.Module.dll`,
`WinDivert.dll`, `WinDivert64.sys`, `WinDivert-LICENSE.txt`,
`THIRD_PARTY_NOTICES.md`, `LICENSE`, `manifest.json`, and
`UuPatchProfiles.json`.

`README.md`, `UU_ACCELERATOR.md`, and `UU_ACCELERATOR.zh-CN.md` are
documentation-only and must not be staged into the release ZIP.
`ProxiFyre.Probe.dll` is diagnostic-only and is also excluded from the
production package.

`.github/workflows/build.yml` builds that package on `push` to `main`, on
`pull_request` targeting `main`, and on `workflow_dispatch`. It runs the
resolver unit tests and the driver-free self-tests before packaging, then
uploads artifact `proxifyre-win-x64` containing the ZIP and a sibling
`build-metadata.json`. The metadata records the package SHA-256, commit, run ID,
and manifest version; it is deliberately kept outside the ZIP so the entry
contract above stays fixed.

`.github/workflows/release.yml` publishes from a `v*` tag push or a manual
`workflow_dispatch`. `.github/scripts/resolve-build-run.mjs` resolves the tag
commit and binds it to a single already-successful `build.yml` `push` run on
`main`; a missing, running, failed, or mismatched run fails the release instead
of waiting. Publication verifies `build-metadata.json`, the ZIP SHA-256, and the
packaged `manifest.json` version, refuses to overwrite an existing Release, and
creates a normal (non-draft) Release with `gh release create --verify-tag`. The
uploaded asset is named `proxifyre-<version>-build-<runId>-<shortSha>.zip`.
