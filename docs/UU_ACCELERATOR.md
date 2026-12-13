# UU Accelerator Handling

[简体中文](UU_ACCELERATOR.zh-CN.md)

## Scope

This document describes the UU compatibility path implemented by ProxiFyre:
the UU components involved, the policy values passed between them, the
functions that are patched, and the runtime mechanics used to patch only the
loaded `local_proxy.dll` image.

UU uses the Windows Filtering Platform (WFP) for this path. ProxiFyre applies
its compatibility patch from the WPF UI and does not modify the installed DLL,
its on-disk bytes, or its Authenticode signature.

UU policy has two distinct layers. A process-eligibility layer decides whether
an executable may use UU acceleration at all. A flow-policy layer then decides
whether an already eligible process may use acceleration for a particular
destination. The compatibility patch changes only the second layer.

## Components

| Component | Responsibility |
| --- | --- |
| `uu.exe` | UI, process selection, driver installation, and runtime lifetime management. |
| `local_proxy.dll` | Loads UU policy, selects the accelerated process and proxy endpoint, and configures the UU WFP driver. |
| `uuwfp.sys` | WFP callout driver. Intercepts selected TCP, UDP, and ICMP flows and exchanges packet or connection state with `local_proxy.dll`. |
| `uunetfilter.sys` | Generic NetFilter2/NF3 redirect path used by some UU modes. It does not own the domain whitelist policy. |

The installed UI is a 32-bit process. `local_proxy.dll` is loaded into the UU
process when acceleration starts. The current installation directory names and
the spoofed file version are not reliable identity values: multiple UU builds
can report `local_proxy.dll` version `9.9.9.99`.

## Runtime Data Flow

1. `uu.exe` selects an application and starts the local proxy runtime.
2. `start_local_proxy` loads the UU policy and creates the local policy state.
3. `local_proxy.dll` parses process, domain, IP, port, protocol, and routing
   configuration.
4. Per-flow handling first evaluates the process-eligibility layer
   (`[proxy-acl]`). It compares the owner against game names, fuzzy names,
   publishers, publisher IDs, process signatures, and the configured
   whitelist selectors. An unrelated process is never made eligible by the
   compatibility patch.
5. Only after the process layer accepts the owner do the TCP and UDP paths
   evaluate flow policy: process-domain restrictions, `ip_port_hijack`
   destination matching, destination ban lists, browser QUIC policy, and UDP
   traffic rules. The flow then continues into proxy selection.
6. `local_proxy.dll` writes the selected runtime values to
   `HKLM\SYSTEM\CurrentControlSet\Services\uuwfp\Parameters`.
7. The same module configures `uuwfp.sys` through control IOCTLs:

   | IOCTL | Operation |
   | --- | --- |
   | `0x120004` | Read queued driver packet or ICMP events. |
   | `0x120008` | Set the driver signal event. |
   | `0x12000C` | Set the remote proxy IP and port. |
   | `0x120010` | Set the `svchost` or DoSvc PID used by the driver. |
   | `0x120014` | Read a pending TCP SYN item. |
   | `0x120018` | Set the TCP SYN signal event. |
   | `0x12001C` | Complete or release a TCP SYN item. |

`uuwfp.sys` receives process and endpoint state, but it does not receive or
parse domain names. Domain and destination policy decisions are completed in
`local_proxy.dll` before the driver is configured.

## Policy Model

UU evaluates acceleration policy in two layers. The compatibility patch only
changes the second layer.

| Layer | Decides | Inputs | Patched |
| --- | --- | --- | --- |
| Process eligibility / ProxyAcl | Whether a process may use UU acceleration at all. | Game whitelist, game names, fuzzy game names, publishers, fuzzy publishers, process signatures, `tcp_whitelists`, `udp_whitelists`. | No |
| Flow policy | Whether an already eligible process may use acceleration for a specific destination. | `process_domain_restriction`, `ip_port_hijack`, `banlist`, `block_browser_quic` with `browser_processes`, and `game_main_traffic_rules`. | Yes, at the seven return points described below. |

### Process Eligibility / ProxyAcl

The process layer identifies whether the owner of a flow belongs to the
selected application or game. It compares the executable name, fuzzy name
patterns, publisher names, UWP publisher IDs, and a process signature. The
`tcp_whitelists` and `udp_whitelists` values extend the eligible set.

This layer is evaluated before the patched functions. An unrelated process is
never made eligible by the compatibility patch, even though the later flow
checks are neutralized.

### Flow Policy

After the process layer accepts the owner, the TCP and UDP paths decide whether
the destination itself is accelerated. The flow layer consumes:

- `process_domain_restriction` for the selected process/domain combination;
- `ip_port_hijack` for destination IP, port, domain-regex, and hijack-target
  matching;
- `banlist` for destination IP/port entries that must not be accelerated;
- `block_browser_quic` and `browser_processes` for browser QUIC handling;
- `game_main_traffic_rules` for UDP port-range and IP-network rules.

`driver_tcp_sync_whitelist` is also loaded by UU, but it belongs to the
driver-side TCP SYN path rather than the seven patched flow checks. It remains
active.

## Policy Variables

The compatibility patch preserves the policy objects and only changes the
return value of the listed checks. The values involved in this path are:

| Value | Consumed by | Purpose | Patch interaction |
| --- | --- | --- | --- |
| `process_domain_restriction` | TCP/UDP process-domain checks | Domain rules associated with the selected process. | The patched functions report no restriction. |
| `tcp_whitelists` | Process eligibility / ProxyAcl | TCP acceleration selectors. | Preserved. |
| `udp_whitelists` | Process eligibility / ProxyAcl | UDP acceleration selectors. | Preserved. |
| `ip_port_hijack` | Destination / ProxyAcl match | Domain-regex or IP/mask rules with port ranges and hijack target metadata (`hijack_ip`, `hijack_port`, `xor_key`). | Every destination is treated as a match. |
| `banlist` | TCP and UDP destination ban checks | Destination IP ranges keyed by port. | Ban checks report no match. |
| `block_browser_quic` | Browser QUIC check | Enables or disables the browser QUIC block. | The check reports no block. |
| `browser_processes` | Browser QUIC check | Process names treated as browsers. | Preserved; the check is short-circuited before evaluating the result. |
| `game_main_traffic_rules` | UDP destination/port block rules | Port ranges, IP networks with prefix lengths, and per-rule allow/block flags. | Block rules report no match. |
| `driver_tcp_sync_whitelist` | Driver TCP SYN path | TCP SYN whitelist used by the UU driver path. | Preserved and not patched. |
| `proxy_pid` | Proxy selection | PID of the selected local proxy process. | Preserved. |
| `proxy_name` | Proxy selection | Executable or process name associated with the selected proxy. | Preserved. |
| `proxy_ip` | Driver configuration | Remote proxy address handed to `uuwfp.sys`. | Preserved. |
| `proxy_port` | Driver configuration | Remote proxy port handed to `uuwfp.sys`. | Preserved. |
| `u_on` | Service parameters | UU local proxy enable flag. | Preserved. |
| `i_on` | Service parameters | IP/interface policy enable flag. | Preserved. |
| `t_s_on` | Service parameters | TCP SYN handling flag. | Preserved. |
| `update_sni_ext_port` | SNI-extension routing | Auxiliary port used by the SNI-extension path. | Preserved. |
| `netask_port` | Auxiliary routing | Port used by the netask path. | Preserved. |
| `region_lock_config` | Region-lock path | Region rules consumed by the region-lock checks. | Preserved. |
| `pattern_rule` | UDP pattern path | UDP pattern rules used by the region-lock and pattern checks. | Preserved. |

The rule lists are supplied by UU configuration or its backend. The DLL
contains the field names and matching logic; the concrete domain, IP, and port
values are not fixed in the DLL.

These values remain owned by UU. ProxiFyre does not write them and does not
replace them with fixed values.

## Patched Functions

The patch targets seven `local_proxy.dll` policy functions. The names below are
stable ProxiFyre diagnostic identifiers, not exported DLL symbols. They
describe each target's caller-visible contract:

| Function | Current RVA | Patched return | Caller-visible effect |
| --- | ---: | --- | --- |
| `UuPatch_DisableTcpProcessDomainRestriction` | `0x526C0` | `false`, callee cleanup `8` | The TCP path reports no process-domain restriction. |
| `UuPatch_DisableUdpProcessDomainRestriction` | `0xB2A10` | `false`, callee cleanup `16` | The UDP path reports no process-domain restriction. |
| `UuPatch_TreatEveryDestinationAsProxyAclMatch` | `0x996A0` | `true`, callee cleanup `12` | Every destination that already passed process selection is treated as an ACL match. |
| `UuPatch_DisableTcpDestinationBanList` | `0x9A770` | `false`, callee cleanup `4` | TCP destinations are not rejected by the destination ban list. |
| `UuPatch_DisableUdpGameBanList` | `0x9A870` | `false`, callee cleanup `4` | UDP game destinations are not rejected by the game ban list. |
| `UuPatch_DisableBrowserQuicBlock` | `0x994B0` | `false`, callee cleanup `12` | Browser QUIC traffic is not blocked by this policy check. |
| `UuPatch_DisableUdpDestinationPortBlockRules` | `0x9DC80` | `false`, callee cleanup `4` | UDP destination and port block rules do not reject the flow. |

The replacement bytes are:

| Function | Original prefix | Replacement |
| --- | --- | --- |
| TCP process-domain restriction | `55 8B EC 6A FF` | `32 C0 C2 08 00` |
| UDP process-domain restriction | `55 8B EC 6A FF` | `32 C0 C2 10 00` |
| Proxy ACL destination match | `55 8B EC 6A FF` | `B0 01 C2 0C 00` |
| TCP destination ban list | `55 8B EC 83 EC` | `32 C0 C2 04 00` |
| UDP game ban list | `55 8B EC 83 EC` | `32 C0 C2 04 00` |
| Browser QUIC block | `55 8B EC 6A FF` | `32 C0 C2 0C 00` |
| UDP destination/port block rules | `55 8B EC 83 EC` | `32 C0 C2 04 00` |

The stubs use the target function's own return convention:

- `32 C0` is `xor al, al`, returning `false`.
- `B0 01` is `mov al, 1`, returning `true`.
- `C2 imm16` is a callee-cleaned return with the original argument width.

Every replacement is exactly five bytes long and replaces only the original
five-byte prefix. The rest of the function remains in memory but is never
reached.

## Patched Check Semantics

The rule data is still loaded and retained. The patch only replaces the
function result that the caller observes.

### TCP Process-Domain Restriction (`0x526C0`)

The original function receives a process name and a domain, plus an optional
per-process key. It consults several rule containers:

- an early allow/bypass container;
- plain domain entries;
- entries prefixed with `-`;
- entries prefixed with `~`;
- a second per-process container.

The function returns a restriction result for the process/domain combination.
The TCP path treats a nonzero result as a restriction and does not accelerate
that destination. Its diagnostic message is
`match process domain restriction, process_name = ..., domain = ...`.

The patch returns `false`, so the caller sees no restriction.

### UDP Process-Domain Restriction (`0xB2A10`)

This is the UDP counterpart. It evaluates the UDP process/domain containers
and produces the same caller-visible restriction result. The patch returns
`false`.

### Destination / ProxyAcl Match (`0x996A0`)

The original function matches the destination address and port against the
parsed `ip_port_hijack` rules. A rule can be selected by a domain regular
expression or by an IP network with a mask. Each rule also carries a port range
and hijack-target metadata:

- `hijack_ip`;
- `hijack_port`;
- `xor_key`;
- the rule type.

The result is stored in the per-flow context and controls whether the TCP path
continues into proxy or hijack handling. The TCP SYN path and the TCP
server-push path both consume this result.

The patch returns `true`, so every destination that already passed process
selection is treated as a match.

### TCP Destination Ban List (`0x9A770`)

The original function reads the destination port from the packet address,
looks the port up in the parsed `banlist`, and checks the destination against
the matching entry's IP range. A positive result makes the caller treat the
destination as banned; the caller reports `[tcp] banned game ip` or
`tcp channel is banned`.

The patch returns `false`, so the ban list cannot reject the TCP flow.

### UDP Game Ban List (`0x9A870`)

This is the UDP counterpart of the ban-list check. When the original function
returns true, the caller reports
`udp channel: packet to game = ... is banned`. The patch returns `false`.

### Browser QUIC Block (`0x994B0`)

The original function checks whether the packet is UDP destination port 443
(`0x1BB`) and whether the owning process is covered by the
`block_browser_quic` / `browser_processes` policy. A positive result makes the
caller report `blocked(browser quic)` and remove the packet from the
accelerated path.

The patch returns `false`, so the QUIC policy check does not block the flow.

### UDP Destination/Port Block Rules (`0x9DC80`)

The original function walks `game_main_traffic_rules`. Each rule contains:

- one or more destination-port ranges;
- a list of IP networks with prefix lengths;
- a per-rule allow or block flag.

A flow that matches a blocking rule is reported as
`packet to game = ... is blocked`. The patch returns `false`, so these rules
cannot reject the UDP flow.

## Preserved Policy

The patch is deliberately not a global "accelerate everything" switch. The
following checks remain in force:

- process eligibility (`[proxy-acl]`): game whitelist, fuzzy game names,
  publishers, fuzzy publishers, process signatures, `tcp_whitelists`, and
  `udp_whitelists`;
- `driver_tcp_sync_whitelist`, which belongs to the driver-side TCP SYN path;
- proxy-line selection, region selection, and line-health fallback;
- region-lock and UDP pattern rules used by other UU modes;
- localhost, private, broadcast, multicast, and unsupported-protocol
  handling.

## Effective Behavior

- UU still loads, parses, and stores all policy values. ProxiFyre only rewrites
  the seven function prefixes in the loaded image.
- A process that UU has already selected is no longer rejected by the
  process-domain, `ip_port_hijack`, ban-list, browser QUIC, or UDP
  traffic-rule checks. Its TCP and UDP flows continue into the remaining proxy
  selection and transport logic.
- A process that UU has not selected remains ineligible; the patch does not
  bypass the process-eligibility layer.
- Because the rule objects and the rest of each function body are left in
  place, restoring the original five bytes restores the original behavior
  without rebuilding or replacing the DLL.

## Patch Profile

Patch profiles are stored in `src/Shared/UuPatchProfiles.json`. The maintained
profile is `uu-5247`; its label records UU `6.18.3` and local proxy version
`9.9.9.99`. The signature family is also compatible with the `5248` function
bodies, which resolve to the same seven target RVAs.

Each profile contains:

| Field | Meaning |
| --- | --- |
| `key` | Stable profile identifier used in diagnostics and by the offline patch script. |
| `label` | Human-readable build description. |
| `version` | Metadata only. It is not used to decide compatibility. |
| `sha256` | Exact hash of the original supported `local_proxy.dll`. |
| `patchedSha256` | Exact hash of the matching offline-patched DLL. |
| `targets` | Ordered list of functions changed by this profile. |

Each target contains:

| Field | Meaning |
| --- | --- |
| `name` | Diagnostic name describing the policy check. |
| `rva` | Fixed offset used only when the source hash exactly matches the profile. |
| `signature` | Unique executable-code pattern with `??` wildcards for relocation-sensitive bytes. |
| `signatureOffset` | Offset from the signature match to the first patched byte. Current targets use `0`. |
| `original` | Expected bytes before applying the patch. |
| `patched` | Replacement bytes written at the same address. |

The current signatures wildcard absolute addresses and relative call targets.
This lets the same target functions be found after unrelated DLL layout changes
without guessing addresses.

## Function Resolution

The resolver reads the PE image and scans only executable sections.

1. Compute the SHA256 of `local_proxy.dll`.
2. If the hash exactly matches `sha256` or `patchedSha256`, select that profile.
   The signature is resolved first, and the stored RVA is available as a
   fallback for that exact image.
3. If the hash is unknown, test each complete profile without RVA fallback.
   Every target signature must match exactly once in an executable section.
4. Reject multiple matching profiles.
5. Validate that each resolved address contains either the known original or
   known patched bytes.
6. Reject the complete profile before writing if any target is missing,
   ambiguous, outside the image, or has unexpected bytes.

The live address is calculated as:

```text
module base address + resolved RVA
```

`fileVersion`, product version, installation directory, and the profile label
are not used as compatibility proof.

## Runtime Write Procedure

`UuRuntimePatcher` implements the memory patch:

1. Enumerate UU processes under the UU installation roots or with a matching
   `uu`/`uu_*` process name.
2. Find the loaded `local_proxy.dll` and read its loaded module path and base
   address.
3. Resolve and validate the complete profile against the on-disk PE image.
4. Read the live target bytes and classify each function as original or
   patched.
5. For `Apply`, suspend the target process and revalidate every target before
   changing any bytes.
6. Change the target page protection to `PAGE_EXECUTE_READWRITE`.
7. Write each replacement through `WriteProcessMemory`.
8. Flush the instruction cache with `FlushInstructionCache`.
9. Restore the previous page protection.
10. Resume the process. If a write fails, roll back the writes completed in
    that operation.

`Restore` uses the same procedure in reverse, replacing known patched bytes
with the stored original bytes. The installed DLL is never opened for writing.

## UI Monitoring

The left-rail Settings page (`Ctrl+6`) exposes the UU runtime patch through
`enableUuWhitelistPatch` in `app-config.json`.

- The UI reports whether `local_proxy.dll` is original, partially patched, or
  fully patched.
- Turning the switch on applies the patch after confirmation.
- Turning the switch off restores the original bytes in the live process.
- While enabled, ProxiFyre checks UU every three seconds and reapplies the
  patch after UU restarts or reloads `local_proxy.dll`.
- If UU is elevated and ProxiFyre is not, enabling the switch requests `runas`
  elevation before inspecting or changing UU memory.
- A normal UI shutdown restores the patch if that UI session applied it.

The same Settings page exposes the `detailed` logging switch. It defaults to
off. Saving sends a reload to a running module; when that reload is accepted,
the relay applies the setting without restarting its packet-processing state.

## Offline Patch Script

`scripts/patch-uu-whitelist.ps1` can create or install an on-disk patched copy
for diagnostics. It uses the same profile, exact-hash path, and dynamic
signature resolution as the runtime patcher.

The normal WPF runtime path does not use the offline script and does not
replace the installed DLL.

## Limitations

- A compatible build must preserve all seven target signatures and known
  original or patched bytes.
- A changed function body requires a new or updated profile.
- A signature must match exactly once in the executable sections.
- Process eligibility remains mandatory. The patch only affects processes
  that UU has already selected.
- The driver-side `driver_tcp_sync_whitelist` remains active; the patch does
  not neutralize the TCP SYN whitelist used by the driver path.
- Localhost, private, broadcast, multicast, unsupported protocol, unavailable
  proxy line, and region/health fallback paths are outside this patch.
- Runtime patching requires access to the UU process. Protected processes or an
  elevated UU instance can require ProxiFyre to run elevated as well.
- Restarting UU discards the patch from memory. The installed DLL remains
  unchanged.
