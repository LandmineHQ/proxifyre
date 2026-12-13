# UU 加速器兼容处理

[English](UU_ACCELERATOR.md)

## 范围

本文说明 ProxiFyre 实现的 UU 兼容路径，包括涉及的 UU 组件、组件之间传递的
策略值、被修补的函数，以及只修改已加载 `local_proxy.dll` 映像的运行时机制。

UU 的该路径使用 Windows Filtering Platform (WFP)。ProxiFyre 从 WPF 界面应用
兼容补丁，不修改已安装 DLL 的磁盘内容，也不修改其 Authenticode 签名。

UU 策略分为两个独立层次。进程资格层决定某个可执行文件是否可以使用 UU
加速；流策略层再决定已经具备资格的进程是否可以为某个具体目标使用加速。
兼容补丁只修改第二层。

## 组件

| 组件 | 职责 |
| --- | --- |
| `uu.exe` | 界面、进程选择、驱动安装和运行时生命周期管理。 |
| `local_proxy.dll` | 加载 UU 策略，选择加速进程和代理端点，并配置 UU WFP 驱动。 |
| `uuwfp.sys` | WFP callout 驱动。拦截选定的 TCP、UDP 和 ICMP 流，并与 `local_proxy.dll` 交换报文或连接状态。 |
| `uunetfilter.sys` | 部分 UU 模式使用的通用 NetFilter2/NF3 重定向路径，不负责域名白名单策略。 |

UU 界面是 32 位进程。加速开始时，`local_proxy.dll` 被加载到 UU 进程。当前
安装目录名和伪造的文件版本不能作为可靠身份标识：多个 UU 版本的
`local_proxy.dll` 都可能报告版本 `9.9.9.99`。

## 运行时数据流

1. `uu.exe` 选择目标应用并启动本地代理运行时。
2. `start_local_proxy` 加载 UU 策略并创建本地策略状态。
3. `local_proxy.dll` 解析进程、域名、IP、端口、协议和路由配置。
4. 每个流首先评估进程资格层（`[proxy-acl]`）。它会把流所属进程与游戏名、
   模糊游戏名、发布者、发布者 ID、进程签名以及配置的加速选择条件进行比对。
   兼容补丁不会让无关进程变为可加速进程。
5. 只有进程层接受该流后，TCP 和 UDP 路径才评估流策略：进程域名限制、
   `ip_port_hijack` 目标匹配、目标封禁列表、浏览器 QUIC 策略和 UDP
   流量规则。之后该流继续进入代理选择。
6. `local_proxy.dll` 将选定的运行时值写入
   `HKLM\SYSTEM\CurrentControlSet\Services\uuwfp\Parameters`。
7. 同一模块通过控制 IOCTL 配置 `uuwfp.sys`：

   | IOCTL | 操作 |
   | --- | --- |
   | `0x120004` | 读取排队的驱动报文或 ICMP 事件。 |
   | `0x120008` | 设置驱动信号事件。 |
   | `0x12000C` | 设置远端代理 IP 和端口。 |
   | `0x120010` | 设置驱动使用的 `svchost` 或 DoSvc PID。 |
   | `0x120014` | 读取待处理的 TCP SYN 项。 |
   | `0x120018` | 设置 TCP SYN 信号事件。 |
   | `0x12001C` | 完成或释放 TCP SYN 项。 |

`uuwfp.sys` 接收进程和端点状态，但不接收或解析域名。域名和目标策略判断在
`local_proxy.dll` 中完成，然后再配置驱动。

## 策略模型

UU 分两层评估加速策略。兼容补丁只修改第二层。

| 层次 | 决定内容 | 输入 | 是否被修补 |
| --- | --- | --- | --- |
| 进程资格 / ProxyAcl | 某个进程是否可以使用 UU 加速。 | 游戏白名单、游戏名、模糊游戏名、发布者、模糊发布者、进程签名、`tcp_whitelists`、`udp_whitelists`。 | 否 |
| 流策略 | 已经具备资格的进程是否可以为某个具体目标使用加速。 | `process_domain_restriction`、`ip_port_hijack`、`banlist`、`block_browser_quic` 与 `browser_processes`、`game_main_traffic_rules`。 | 是，即下文七个返回值点。 |

### 进程资格 / ProxyAcl

进程层判断流所属进程是否属于所选应用或游戏。它会比对可执行文件名、模糊名称
模式、发布者名称、UWP 发布者 ID 和进程签名。`tcp_whitelists` 与
`udp_whitelists` 用于扩展具备资格的进程集合。

该层在七个被修补函数之前执行。即使后续流检查被中和，兼容补丁也不会让无关
进程获得加速资格。

### 流策略

进程层接受该流后，TCP 和 UDP 路径才判断目标本身是否加速。流策略使用：

- `process_domain_restriction`：所选进程与域名的组合；
- `ip_port_hijack`：目标 IP、端口、域名正则和 hijack 目标匹配；
- `banlist`：不应被加速的目标 IP/端口条目；
- `block_browser_quic` 与 `browser_processes`：浏览器 QUIC 处理；
- `game_main_traffic_rules`：UDP 端口范围和 IP 网段规则。

`driver_tcp_sync_whitelist` 也会被 UU 加载，但它属于驱动侧 TCP SYN 路径，
不属于七个被修补的流检查，因此仍然生效。

## 策略变量

兼容补丁保留原有策略对象，只修改下列检查的返回值。该路径涉及的值如下：

| 值 | 使用方 | 用途 | 补丁交互 |
| --- | --- | --- | --- |
| `process_domain_restriction` | TCP/UDP 进程域名检查 | 与所选进程关联的域名规则。 | 被修补函数报告无限制。 |
| `tcp_whitelists` | 进程资格 / ProxyAcl | TCP 加速选择条件。 | 保留。 |
| `udp_whitelists` | 进程资格 / ProxyAcl | UDP 加速选择条件。 | 保留。 |
| `ip_port_hijack` | 目标 / ProxyAcl 匹配 | 域名正则或 IP/mask 规则，含端口范围和 hijack 目标元数据（`hijack_ip`、`hijack_port`、`xor_key`）。 | 所有目标都被视为匹配。 |
| `banlist` | TCP 与 UDP 目标封禁检查 | 按端口索引的目标 IP 段。 | 封禁检查报告无匹配。 |
| `block_browser_quic` | 浏览器 QUIC 检查 | 启用或关闭浏览器 QUIC 阻断。 | 检查报告不阻断。 |
| `browser_processes` | 浏览器 QUIC 检查 | 被视为浏览器的进程名。 | 保留；在评估结果前该检查已被短路。 |
| `game_main_traffic_rules` | UDP 目标/端口封锁规则 | 端口范围、带前缀长度的 IP 网段，以及每条规则的允许/阻止标志。 | 封锁规则报告无匹配。 |
| `driver_tcp_sync_whitelist` | 驱动 TCP SYN 路径 | UU 驱动路径使用的 TCP SYN 白名单。 | 保留，未修补。 |
| `proxy_pid` | 代理选择 | 已选择的本地代理进程 PID。 | 保留。 |
| `proxy_name` | 代理选择 | 与所选代理关联的可执行文件或进程名。 | 保留。 |
| `proxy_ip` | 驱动配置 | 传递给 `uuwfp.sys` 的远端代理地址。 | 保留。 |
| `proxy_port` | 驱动配置 | 传递给 `uuwfp.sys` 的远端代理端口。 | 保留。 |
| `u_on` | 服务参数 | UU 本地代理启用标志。 | 保留。 |
| `i_on` | 服务参数 | IP/接口策略启用标志。 | 保留。 |
| `t_s_on` | 服务参数 | TCP SYN 处理标志。 | 保留。 |
| `update_sni_ext_port` | SNI 扩展路由 | SNI 扩展路径使用的辅助端口。 | 保留。 |
| `netask_port` | 辅助路由 | netask 路径使用的端口。 | 保留。 |
| `region_lock_config` | 区域锁定路径 | 区域锁定检查使用的规则。 | 保留。 |
| `pattern_rule` | UDP 模式路径 | 区域锁定和模式检查使用的 UDP 模式规则。 | 保留。 |

规则列表由 UU 配置或其后台提供。DLL 中包含字段名和匹配逻辑；具体域名、IP
和端口值并非固定在 DLL 中。

这些值仍由 UU 管理。ProxiFyre 不写入这些值，也不会用固定值替换它们。

## 被修补的函数

补丁目标为 `local_proxy.dll` 中的七个策略函数。下表中的名称是 ProxiFyre
使用的稳定诊断标识，不是 DLL 导出符号。它们描述各目标的调用方可见契约：

| 函数 | 当前 RVA | 修补后返回 | 调用方可见效果 |
| --- | ---: | --- | --- |
| `UuPatch_DisableTcpProcessDomainRestriction` | `0x526C0` | `false`，callee cleanup `8` | TCP 路径报告无进程域名限制。 |
| `UuPatch_DisableUdpProcessDomainRestriction` | `0xB2A10` | `false`，callee cleanup `16` | UDP 路径报告无进程域名限制。 |
| `UuPatch_TreatEveryDestinationAsProxyAclMatch` | `0x996A0` | `true`，callee cleanup `12` | 已通过进程选择的目标都被视为 ACL 匹配。 |
| `UuPatch_DisableTcpDestinationBanList` | `0x9A770` | `false`，callee cleanup `4` | TCP 目标不再被目标封禁列表拒绝。 |
| `UuPatch_DisableUdpGameBanList` | `0x9A870` | `false`，callee cleanup `4` | UDP 游戏目标不再被游戏封禁列表拒绝。 |
| `UuPatch_DisableBrowserQuicBlock` | `0x994B0` | `false`，callee cleanup `12` | 浏览器 QUIC 报文不再被该策略检查阻止。 |
| `UuPatch_DisableUdpDestinationPortBlockRules` | `0x9DC80` | `false`，callee cleanup `4` | UDP 目标和端口封锁规则不再拒绝该流。 |

替换字节如下：

| 函数 | 原始前缀 | 替换字节 |
| --- | --- | --- |
| TCP 进程域名限制 | `55 8B EC 6A FF` | `32 C0 C2 08 00` |
| UDP 进程域名限制 | `55 8B EC 6A FF` | `32 C0 C2 10 00` |
| 代理 ACL 目标匹配 | `55 8B EC 6A FF` | `B0 01 C2 0C 00` |
| TCP 目标封禁列表 | `55 8B EC 83 EC` | `32 C0 C2 04 00` |
| UDP 游戏封禁列表 | `55 8B EC 83 EC` | `32 C0 C2 04 00` |
| 浏览器 QUIC 阻止 | `55 8B EC 6A FF` | `32 C0 C2 0C 00` |
| UDP 目标/端口封锁规则 | `55 8B EC 83 EC` | `32 C0 C2 04 00` |

这些桩代码沿用目标函数自身的返回约定：

- `32 C0` 是 `xor al, al`，返回 `false`。
- `B0 01` 是 `mov al, 1`，返回 `true`。
- `C2 imm16` 是保留原参数清理宽度的 callee cleanup 返回。

每个替换都恰好为五字节，只替换原始五字节前缀。函数其余字节仍保留在内存中，
但不会被执行。

## 被修补检查的语义

规则数据仍会被加载和保留。补丁只替换调用方观察到的函数返回值。

### TCP 进程域名限制（`0x526C0`）

原函数接收进程名和域名，以及一个可选的进程内键。它会查询多组规则容器：

- 一个前置允许/旁路容器；
- 普通域名条目；
- 以 `-` 为前缀的条目；
- 以 `~` 为前缀的条目；
- 第二个进程内容器。

该函数返回进程/域名组合的限制结果。TCP 路径把非零结果视为限制，因此不会
加速该目标。其诊断信息为
`match process domain restriction, process_name = ..., domain = ...`。

补丁返回 `false`，因此调用方看到的是无限制。

### UDP 进程域名限制（`0xB2A10`）

这是 UDP 方向的对应函数。它评估 UDP 的进程/域名容器，并产生相同的调用方
可见限制结果。补丁返回 `false`。

### 目标 / ProxyAcl 匹配（`0x996A0`）

原函数会把目标地址和端口与解析后的 `ip_port_hijack` 规则进行匹配。规则可以
按域名正则选择，也可以按带掩码的 IP 网段选择。每条规则还带有端口范围和
hijack 目标元数据：

- `hijack_ip`；
- `hijack_port`；
- `xor_key`；
- 规则类型。

结果会存入每个流的上下文，用于控制 TCP 路径是否继续进入代理或 hijack
处理。TCP SYN 路径和 TCP server-push 路径都会使用该结果。

补丁返回 `true`，因此所有已经通过进程选择的目标都被视为匹配。

### TCP 目标封禁列表（`0x9A770`）

原函数从报文地址中读取目标端口，在解析后的 `banlist` 中查找该端口，再把
目标与该条目的 IP 段进行比对。命中时调用方会把目标视为被封禁，并报告
`[tcp] banned game ip` 或 `tcp channel is banned`。

补丁返回 `false`，因此封禁列表无法拒绝 TCP 流。

### UDP 游戏封禁列表（`0x9A870`）

这是 UDP 方向的封禁检查。原函数返回 true 时，调用方报告
`udp channel: packet to game = ... is banned`。补丁返回 `false`。

### 浏览器 QUIC 阻断（`0x994B0`）

原函数检查报文是否为 UDP 目标端口 443（`0x1BB`），以及所属进程是否被
`block_browser_quic` / `browser_processes` 策略覆盖。命中时调用方报告
`blocked(browser quic)`，并把该报文从加速路径中移除。

补丁返回 `false`，因此 QUIC 策略检查不会阻断该流。

### UDP 目标/端口封锁规则（`0x9DC80`）

原函数会遍历 `game_main_traffic_rules`。每条规则包含：

- 一个或多个目标端口范围；
- 一组带前缀长度的 IP 网段；
- 每条规则的允许或阻止标志。

命中阻止规则的流会被报告为 `packet to game = ... is blocked`。补丁返回
`false`，因此这些规则无法拒绝 UDP 流。

## 保留的策略

该补丁刻意不是全局“全部加速”开关。以下检查仍然生效：

- 进程资格（`[proxy-acl]`）：游戏白名单、模糊游戏名、发布者、模糊发布者、
  进程签名、`tcp_whitelists` 和 `udp_whitelists`；
- `driver_tcp_sync_whitelist`：属于驱动侧 TCP SYN 路径；
- 代理线路选择、区域选择和线路健康回退；
- 其他 UU 模式使用的区域锁定和 UDP 模式规则；
- localhost、私有地址、广播、组播和不支持协议的处理。

## 生效行为

- UU 仍会加载、解析并保存全部策略值。ProxiFyre 只改写已加载映像中的七个
  函数前缀。
- UU 已经选中的进程不会再被进程域名、`ip_port_hijack`、封禁列表、浏览器
  QUIC 或 UDP 流量规则拒绝。其 TCP 和 UDP 流会继续进入剩余的代理选择和
  传输逻辑。
- UU 未选中的进程仍然没有资格；补丁不会绕过进程资格层。
- 由于规则对象和每个函数体的其余部分都保留在原位，只需恢复原始五字节即可
  恢复原行为，无需重建或替换 DLL。

## 补丁配置

补丁配置保存在 `src/Shared/UuPatchProfiles.json`。当前维护的 profile 为
`uu-5247`，其标签记录 UU `6.18.3` 和本地代理版本 `9.9.9.99`。该签名族
同样兼容 `5248` 的函数体，两者解析到相同的七个目标 RVA。

每个 profile 包含：

| 字段 | 含义 |
| --- | --- |
| `key` | 用于诊断和离线补丁脚本的稳定 profile 标识。 |
| `label` | 供人阅读的版本描述。 |
| `version` | 仅作元数据，不用于判断兼容性。 |
| `sha256` | 受支持原始 `local_proxy.dll` 的精确哈希。 |
| `patchedSha256` | 对应离线补丁 DLL 的精确哈希。 |
| `targets` | 此 profile 要修改的函数列表。 |

每个目标包含：

| 字段 | 含义 |
| --- | --- |
| `name` | 描述策略检查的诊断名称。 |
| `rva` | 仅在源文件哈希与 profile 精确匹配时使用的固定偏移。 |
| `signature` | 唯一可执行代码模式，使用 `??` 通配重定位敏感字节。 |
| `signatureOffset` | 从签名匹配位置到首个修改字节的偏移。当前目标均为 `0`。 |
| `original` | 补丁前的预期字节。 |
| `patched` | 写入相同地址的替换字节。 |

当前签名会通配绝对地址和相对调用目标。因此，即使 DLL 的其他部分布局发生
变化，只要能唯一找到这些目标函数，就不需要猜测新地址。

## 函数定位

定位器读取 PE 映像，并且只扫描可执行节。

1. 计算 `local_proxy.dll` 的 SHA256。
2. 如果哈希精确匹配 `sha256` 或 `patchedSha256`，选择该 profile。优先使用
   签名定位；只有该精确映像可以使用配置中的 RVA 作为回退。
3. 如果哈希未知，则在没有 RVA 回退的条件下检查每个完整 profile。每个目标
   签名必须在可执行节中恰好匹配一次。
4. 如果多个 profile 同时匹配，则拒绝。
5. 验证每个解析地址包含已知原始字节或已知补丁字节。
6. 如果任一目标缺失、匹配不唯一、位于映像外或字节不符合预期，则在写入前
   拒绝整个 profile。

运行时目标地址计算方式为：

```text
模块基址 + 解析得到的 RVA
```

`fileVersion`、产品版本、安装目录和 profile 标签都不能作为兼容性证明。

## 运行时写入流程

`UuRuntimePatcher` 执行内存补丁：

1. 枚举 UU 安装根目录下或进程名匹配 `uu`/`uu_*` 的 UU 进程。
2. 找到已加载的 `local_proxy.dll`，读取模块路径和基址。
3. 对磁盘 PE 映像解析并验证完整 profile。
4. 读取运行时目标字节，将每个函数分类为原始或已补丁状态。
5. 执行 `Apply` 时暂停目标进程，并在修改任何字节前重新验证全部目标。
6. 将目标页权限改为 `PAGE_EXECUTE_READWRITE`。
7. 通过 `WriteProcessMemory` 写入替换字节。
8. 使用 `FlushInstructionCache` 刷新指令缓存。
9. 恢复原页权限。
10. 恢复进程运行。如果写入失败，则回滚本次操作已经完成的写入。

`Restore` 使用相同流程反向操作，将已知补丁字节恢复为保存的原始字节。已安装
DLL 永远不会以写入方式打开。

## 界面监控

左侧导航的设置页（Ctrl+6）通过 `app-config.json` 中的
`enableUuWhitelistPatch` 控制 UU 运行时补丁。

- 界面会报告 `local_proxy.dll` 的状态：原始、部分修补或完全修补。
- 打开开关并确认后应用补丁。
- 关闭开关后恢复运行时进程中的原始字节。
- 开关启用期间，每三秒检查一次 UU；UU 重启或重新加载 `local_proxy.dll`
  后自动重新应用补丁。
- 如果 UU 已提升权限而 ProxiFyre 没有，则在检查或修改 UU 内存前通过
  `runas` 请求提升权限。
- ProxiFyre 正常关闭且当前界面会话应用过补丁时，退出前恢复原始字节。

同一设置页还提供 `detailed` 日志开关，默认关闭。保存后会向已载入模组
发送重载命令；该命令被接受后，中继无需重启报文处理状态即可应用新设置。

## 离线补丁脚本

`scripts/patch-uu-whitelist.ps1` 可以创建或安装用于诊断的磁盘补丁副本。它
使用与运行时补丁器相同的 profile、精确哈希路径和动态签名定位。

正常 WPF 运行时路径不使用离线脚本，也不会替换已安装 DLL。

## 限制

- 兼容版本必须保留全部七个目标签名，并且字节应为已知原始或补丁状态。
- 函数体发生变化时，必须新增或更新 profile。
- 签名必须在可执行节中恰好匹配一次。
- 进程资格始终是必要条件。补丁只影响 UU 已经选中的进程。
- 驱动侧 `driver_tcp_sync_whitelist` 仍然生效；补丁不会中和驱动路径使用的
  TCP SYN 白名单。
- Localhost、私有地址、广播、组播、不支持协议、无可用代理线路以及区域/健康
  回退路径不在该补丁范围内。
- 运行时补丁需要访问 UU 进程。受保护进程或已提升权限的 UU 可能要求
  ProxiFyre 同样以管理员权限运行。
- 重启 UU 会丢失内存中的补丁。已安装 DLL 保持不变。
