# TunPilot

TunPilot 是一个面向 Windows 的 TUN 分流管理器项目。目标是让用户按进程、域名或目标地址配置规则，为连接选择直连、指定代理或拒绝。

**v0.12 支持按出口限制双栈 TCP/UDP、将 DNS 查询经代理转为 TCP，并通过 CLI 检查代理状态和探测断线恢复。** TCP 可以从 TLS SNI 和明文 HTTP Host 提取域名。IPv4、IPv6 单播 TCP 和 UDP 支持 DNS 关联、进程和目标地址规则。白名单走 `DIRECT`，其余流量可选择无认证 SOCKS5 出口或 `REJECT`。首次创建网卡可能安装驱动。构建和默认测试不加载 `wintun.dll`。

服务端可以独立运行，桌面端仍为类库。单独调用 `ConfigureNetwork` 只配置地址与路由，进入 TUN 的包仍需调用方处理。**接管默认流量会影响已有连接及未支持的协议。** 程序不修改系统代理、DNS 或防火墙。

## 构建与测试

准备 .NET 10 SDK，在仓库根目录执行以下命令。首次还原需要能访问 NuGet 包源或已有相应的本地缓存。

```powershell
dotnet restore TunPilot.sln
dotnet build TunPilot.sln --no-restore
dotnet test TunPilot.sln --no-build
```

可以直接用 IDE 打开 [TunPilot.sln](TunPilot.sln)。在 Windows 上运行 xUnit 测试，使用本地配置、随机名称的本机管道、模拟进程事件、构造的连接表和 IP 包、Wintun 和网络配置替身，以及临时回环 TCP、UDP、DNS 和 SOCKS5 测试端点。默认测试不读取系统连接表、不启用 ETW，不需要公网、管理员权限、虚拟网卡、VPN 账号或外部代理。

## 运行配置

[完整配置示例](examples/config.json) 使用 `version: 1`。把原有 [routing.json](examples/routing.json) 的整个对象放入 `routing` 即可沿用规则。测试项目以 `net10.0-windows` 引用服务端，配置测试不加载驱动。

- `autoStart` 默认关闭。示例的 `tun` 指定自有网卡名称、双栈本地地址和测试路由。`addresses` 使用主机地址和前缀长度，`routes` 与可选的 `excludedRoutes` 使用网络地址和前缀长度。默认接管需要显式配置。配置校验不检查当前系统路由、权限和实际连通性。
- 可选的 `forwarding` 使用下文的转发及嗅探参数，字段名为小驼峰，时间按 `hh:mm:ss` 填写，可带小数秒。`trustedDnsServers` 省略或为 `null` 时观察全部，空数组关闭关联。
- `logging.statusIntervalSeconds` 默认 5，范围 1 到 3600。`logging.maxBytes` 默认 1048576，范围 4096 到 104857600。重复和未知字段均拒绝。

## 控制台

构建后可在仓库根目录离线校验配置。第二条命令仅在管理员测试虚拟机内执行，按下文准备 Wintun，把配置放在管理员可写的受保护目录。

```powershell
dotnet run --no-build --project src/TunPilot.Service -- --validate-config examples/config.json
dotnet run --no-build --project src/TunPilot.Service -- --console --config C:\TunPilot\config.json
```

`autoStart` 为 true 时启动即转发。输入 `start`、`stop`、`restart`、`reload`、`status` 控制会话，`exit`、输入结束或 Ctrl+C 退出并清理。每次启动和重载读取完整文件。热重载仅支持 `routing`，新增未预解析的代理域名、网卡和转发参数变化需重启会话，日志参数变化需重启进程。配置校验失败保留原会话，重启通过校验后先关闭旧会话，若新会话启动失败则报告故障。

状态写入配置路径加 `.status.json`，事件写入同路径加 `.log`，达到上限轮换至 `.log.1`。每次会话独立统计去重后的应用载荷、过滤与丢包原因和可唯一关联的 DNS 地址数。`LastProxyAttempt` 只报告最近一次代理建连结果。停止后保留上一会话统计，进程强退时文件可能过期，请核对时间戳和 PID。

## 命令行控制与运行诊断

在 Windows 测试虚拟机内先启动上面的控制台或下文的 Windows 服务。打开另一个管理员 PowerShell，在仓库根目录运行以下命令。CLI 本身不加载驱动。服务和提权运行的控制台仅允许本机管理员与 SYSTEM 连接，普通权限控制台仅允许同一用户连接。

```powershell
dotnet run --no-build --project src/TunPilot.Cli -- --help
dotnet run --no-build --project src/TunPilot.Cli -- status
dotnet run --no-build --project src/TunPilot.Cli -- diagnostics --json
```

每条命令均可在末尾加 `--json`。成功时返回包含 `RequestId`、`Version`、`Status` 和相应诊断字段的单行对象。`watch` 每次输出一行。顶层 `Error` 表示本次请求失败，`Status.Error` 表示会话故障，`Status.CommandError` 记录最近一次控制操作的错误。`PublishError` 表示写入状态或日志失败，此时请查询实时状态确认命令是否已经生效。

| 命令 | 行为 |
| --- | --- |
| `status`、`watch` | 立即读取内存状态，或每秒读取一次，Ctrl+C 结束观察 |
| `start`、`stop`、`restart`、`reload` | 等待转发启动、停止、重启或规则热重载完成。不会启停 Windows 服务本身 |
| `validate` | 校验宿主当前指定的配置文件，不应用变更。检查其他文件用服务端的 `--validate-config` |
| `logs` | 当前进程最近 32 条命令和事件，按时间从早到晚排列 |
| `routes` | 当前或刚停止会话最近 32 条分流决策，包含协议、目标端口、进程归属状态、域名来源、规则位置和出口类型 |
| `diagnostics` | 汇总状态、配置检查、进程监视模式和错误、事件及分流记录。即使文件无效也可取回报告 |
| `policy`、`proxy list`、`proxy status`、`dns status` | 查询同一份脱敏网络报告，含出口能力、建连、DNS 转发及能力拒绝统计 |
| `proxy test` | 运行中主动向各代理协商 SOCKS5 无认证握手，不连接最终目标 |
| `dns test` | 运行中通过每个已配置代理向 `ProxyTcp` 上游查询 `example.com` 的 A 记录，不写入关联缓存，仍检查出口 TCP 能力 |

网络报告见 `Network`。运行时 `Session` 使用当前规则，未运行时 `File` 展示有效文件配置。代理按 `outbounds` 的零起始下标标识，最多展示 32 项。探测只允许在转发运行中显式触发，每个出口限时 5 秒，超过 32 项拒绝整次探测。任一探测失败返回 `ProbeFailed`，不会更改分流策略。只读查询不会触发探测。CLI 的 `diagnostics` 使用新增的 `NetworkDiagnostics`，原有协议 v1 命令保持原响应结构。

- `Declared` 为声明限制，`Opened` 表示本次规则生效以来成功建立过的 TCP 连接或 UDP 关联。握手成功只验证协议协商。UDP 关联成功不证明公网回包可达。
- `State` 描述最近操作。尚无结果为 `Unknown`，主动探测中为 `Checking`，成功为 `Available`，能力不支持或成功后首次失败为 `Degraded`，其他失败为 `Unavailable`。结合 `Operation`、时间和错误判断。重载后各代理重新统计，新连接继续按规则尝试，不会因故障切换到直连。
- `ConvertedDnsQueries` 和 `FailedDnsQueries` 统计 UDP 转 TCP 的成功和失败，原生 TCP 另计建连。能力拒绝按原始请求统计，UDP 与 IPv6 两列可重叠。策略只约束正在转发的流量，服务退出后没有系统级断网保护。

- 只读命令不改写状态文件、命令序号或事件记录。`Configuration` 描述当前文件，`ApplyWith` 给出应用该文件的方式，可能为 `Start`、`Reload`、`Restart`、`RestartHost`（重启服务进程或控制台）或 `Wait`（等待过渡状态结束）。它不判断文件是否改过，也不探测上游可达性。
- `Routes` 记录最终选择，出口建连结果见 `Status.Traffic`。域名来源为 `Dns`、`Sniffed` 或 `None`。规则下标对应决策时的 `directApps` 或 `rules`，热重载前后的记录可同时存在。近期分流记录仅存于内存，不包含进程路径、地址、域名、规则值、代理名称或载荷。状态仍含主机进程 PID、时间和网卡名称，请勿提交实际诊断数据。
- 退出码为 0 表示请求成功，1 表示服务端返回错误，2 表示参数错误，3 表示连接或响应超时、断连，4 表示拒绝访问，5 表示响应格式或版本不匹配，130 表示取消一次性请求。客户端本地错误的 JSON 只含 `Error`。连接最多等待 2 秒，发送及等待响应共 45 秒。断开或取消等待不会撤回已送达的命令，请先用 `status` 核实，再决定是否重试。
- [ControlClient](src/TunPilot.IPC/ControlClient.cs) 通过本机命名管道 `TunPilot.Control` 通信，无需打开 TCP 端口。[协议版本 1](src/TunPilot.IPC/ControlProtocol.cs) 每连接一问一答，4 字节小端长度后跟 UTF-8 JSON。请求最多 1024 字节，响应最多 65536 字节。请求使用非空 GUID 和 [ControlCommand](src/TunPilot.IPC/ControlMessages.cs) 的准确名称。服务仅操作启动时指定的文件，拒绝额外字段和未知命令。

## Windows 服务

仅在已建立检查点的 Windows 11 x64 测试虚拟机内以管理员权限执行。安装 .NET 10，先按下文校验并解压 Wintun 到 `artifacts/wintun-sdk`。从仓库根目录发布到一个新的、仅管理员和 SYSTEM 可写的目录。服务以 LocalSystem 运行，请保护可执行文件、配置、日志和所有父目录，勿使用普通用户可写目录。配置使用绝对路径。服务与控制台共用全局单实例限制。

```powershell
$ErrorActionPreference = 'Stop'
$app = Join-Path $env:ProgramFiles 'TunPilot'
if ((Test-Path $app) -or (Get-Service TunPilot -ErrorAction SilentlyContinue)) { throw 'Already installed' }
dotnet publish src/TunPilot.Service -c Release --self-contained false -o $app
if ($LASTEXITCODE) { throw 'Publish failed' }
dotnet publish src/TunPilot.Cli -c Release --self-contained false -o "$app\cli"
if ($LASTEXITCODE) { throw 'CLI publish failed' }
Copy-Item artifacts/wintun-sdk/wintun/bin/amd64/wintun.dll $app
Copy-Item artifacts/wintun-sdk/wintun/LICENSE.txt "$app\Wintun-LICENSE.txt"
Copy-Item examples/config.json "$app\config.json"
& "$app\TunPilot.Service.exe" --validate-config "$app\config.json"
if ($LASTEXITCODE) { throw 'Invalid configuration' }
$bin = '"{0}\TunPilot.Service.exe" --service --config "{0}\config.json"' -f $app
New-Service -Name TunPilot -BinaryPathName $bin -StartupType Manual
Start-Service TunPilot
$cli = "$app\cli\TunPilot.Cli.exe"
& $cli validate
& $cli status --json | ConvertFrom-Json
```

示例启动后 Windows 服务为 Running，转发为 Stopped。先将示例代理和路由替换为可达的实验配置并重新校验。执行 `& $cli start` 启动转发，用 `& $cli routes` 查看测试连接，执行 `& $cli stop` 停止转发并检查网卡和路由恢复。

兼容原有服务控制码。例如 `sc.exe control TunPilot 128` 启动转发。控制码返回只表示请求已送达，每次操作后等状态文件的 `CommandNumber` 更新，核对 `LastCommand`、`State`、`Revision` 和 `CommandError`。服务重启后序号重新计数。发生会话故障时检查 `Error` 和系统中网卡、路由的实际状态。

| 控制码 | 功能 |
| --- | --- |
| 128 | 按当前配置启动转发，运行中重复启动不替换会话 |
| 129 | 停止转发并恢复网络，服务继续运行 |
| 130 | 校验配置后重启转发 |
| 131 | 热重载规则，不更改已有连接的出口 |
| 132 | 立即写出状态 |

代理失败不会自动转为直连。上游必须分别支持所需的 TCP、UDP 和地址族。服务停止会释放网卡、恢复原路径，进程强退后依赖 Windows 移除临时设备，不提供进程退出后的流量阻断。Windows 服务是否随系统启动由服务管理器控制，`autoStart` 只控制进程启动后是否立即转发。

卸载前先停止服务，检查测试网卡及其路由消失，必要时恢复虚拟机检查点。以下操作保留配置、日志和发布文件。

```powershell
Stop-Service TunPilot -ErrorAction Stop
sc.exe delete TunPilot
if ($LASTEXITCODE) { throw 'Service deletion failed' }
```

## 启动 TCP 和 UDP 转发

在 Windows 测试虚拟机中准备好下文的 Wintun DLL，以管理员权限运行。以下服务端方法只接管两个文档示例网段。传入本地的有效配置文件路径，取消 `stop` 后等待方法返回。[示例配置](examples/routing.json) 中的地址仅用于演示，实际使用时需换成可达的 SOCKS5 上游。

```csharp
using System.Net;
using TunPilot.Network;
using TunPilot.Routing;
using TunPilot.Service;

static async Task ForwardAsync(string rulesFile, CancellationToken stop)
{
    var engine = RoutingEngine.FromFile(rulesFile);
    using var adapter = WintunAdapter.Create("TunPilot-Lab");
    adapter.StartSession();
    var config = new TunNetworkConfiguration
    {
        Addresses = [new(IPAddress.Parse("192.0.2.1"), 30), new(IPAddress.Parse("2001:db8:5::1"), 126)],
        Routes = [IPNetwork.Parse("198.51.100.0/24"), IPNetwork.Parse("2001:db8:7::/120")]
    };
    await using var session = await WindowsForwardingSession.StartAsync(
        adapter, config, engine, cancellationToken: stop,
        trustedDnsServers: [IPAddress.Parse("198.51.100.53")]);
    await session.Completion;
}
```

[WindowsForwardingSession](src/TunPilot.Service/WindowsForwardingSession.cs) 需要已启动、尚未配置网络的自有会话。启动前先[解析代理域名](src/TunPilot.Dns/ProxyAddressBook.cs)，随后启动归属监视并应用配置。运行期间由转发器独占读包，请勿并行读包、重新配置或停止网卡。取消令牌或 `DisposeAsync()` 会停止转发，等待连接关闭并恢复网络。读取出错也会执行清理，错误通过 `Completion` 和异步释放报告。网卡和驱动会话仍由调用方释放。

| 出口 | TCP | UDP |
| --- | --- | --- |
| `DIRECT` | 连接原目标 IP 和端口 | 使用仅接收原目标回包的已连接套接字 |
| SOCKS5 | 对原目标 IP 和端口发起 `CONNECT`，成功后转发数据 | 每个五元组建立一个 `UDP ASSOCIATE`，保持控制连接并核对中继和原目标 |
| `REJECT` | 回复 RST | 丢弃数据报 |

- [转发器](src/TunPilot.Network/Forwarding/TunForwarder.cs) 按协议、两端地址和端口识别连接，首次观测时查询归属和 DNS 关联，按需等待 TCP 应用数据再选择出口。已有连接保留原出口，规则重载影响后续新连接。Windows 服务端每次复用 UDP 直连发送前都会重新查询绑定。发现重新绑定或归属不再唯一时，关闭原关联并按当前数据报重新分流。
- [出口连接器](src/TunPilot.Proxy/OutboundConnector.cs) 仅支持无认证 SOCKS5。代理连接、握手或中继失败时不会改走直连。代理域名在接管期间使用启动时的解析结果。中继应返回与控制连接同族的 IP、通配地址或已预解析的同族主机名。新增代理域名或地址变更时，停止后重新启动转发。上表描述默认行为，代理 53 端口的例外见下文。
- [Windows 出口选路](src/TunPilot.Network/Windows/WindowsSocketRouting.cs) 为直连、代理控制连接和 UDP 中继分别绑定源地址和非本隧道的发送接口。系统首选本隧道时，从其他可用接口按最长前缀和路由、接口的合计跃点数选择。无路径则连接失败，无需为每个直连目标修改路由。`ExcludedRoutes` 仍可用于让整台机器的指定目的流量绕过接管。
- `ForwardingOptions` 默认允许同时 1024 条连接，每条最多排队 64 个包。建立超时 10 秒，TCP 空闲 10 分钟，UDP 空闲 60 秒。可从 `session.Forwarder` 查看 `ActiveConnections`、`DirectConnections`、`ProxiedConnections`、`RejectedConnections`、`FailedConnections`、`DroppedPackets` 和 `LastError`。单条连接失败不停止其他连接。
- [本机 TCP 处理](src/TunPilot.Network/Forwarding/TcpFlow.cs) 支持分段、累计确认、重传和双向半关闭。单段数据最多 1200 字节，未协商窗口缩放或 SACK，乱序数据依靠发送方重传。[回包](src/TunPilot.Network/Forwarding/TransportPacket.cs) 重新计算校验和。转发器不处理实际 IP 分片、SOCKS5 UDP 分片、组播、网卡子网广播、IPv6 链路本地地址和 ICMP。超过 Wintun 单包上限的返回数据报会被丢弃。

## TLS SNI、HTTP Host 与域名分流

`WindowsForwardingSession` 默认启用嗅探，沿用现有的 `DOMAIN` 和 `DOMAIN-SUFFIX`。如果同一 IP 上的两个站点需要不同出口，把域名规则排在会命中该地址的 `IP-CIDR` 之前。白名单始终优先。

1. [RoutingEngine.Plan](src/TunPilot.Routing/RoutingEngine.cs) 固定本次连接的进程、规则和 DNS 推断。命中白名单、在首条域名规则前已匹配其他规则、没有域名规则、UDP 或目标端口为 53 时直接分流。此时 TCP 仍在出口连接成功后才确认本机握手，拒绝时直接复位 SYN。
2. 其余 TCP 连接先完成本机握手，再检查客户端发出的连续字节，适用于非标准端口。**此时应用的 TCP 连接成功只表示本机握手完成。** [嗅探器](src/TunPilot.Network/Forwarding/TcpDomainSniffer.cs) 重组跨 TCP 分段及多个 TLS 记录的首条 ClientHello，读取唯一的 SNI。明文 HTTP/1.0 和 HTTP/1.1 则等到首个请求头结束，读取唯一的 Host，去除可选端口。两者都按域名规则规范化名称。
3. 有效名称替代本次连接的 DNS 推断，使用同一份规则从头匹配。即使没有域名规则命中新名称，也不会再试旧名称。没有可用名称时保留原判断，包括唯一的 DNS 关联。嗅探结果不写入共享缓存，不触发解析，不改变目标 IP 和端口。出口确定后，已缓存的字节按序只写一次。命中 `REJECT` 时复位本机连接，不打开出口。建连失败也会复位。

通过 `WindowsForwardingSession.StartAsync` 的 `options` 参数传入 `ForwardingOptions` 可调整行为。

| 属性 | 默认值 | 用途 |
| --- | --- | --- |
| `EnableDomainSniffing` | `true` | 设为 `false` 恢复仅按进程、DNS 关联和目标信息分流 |
| `SniffTimeout` | 1 秒 | 从收到本机握手确认起计时，分段到达不会续期。服务端先发数据的协议可能等待这段时间 |
| `MaxSniffBytes` | 16384 | 每条连接最多检查的字节数，可设为 1 到 65536。超出部分仍随原数据转发到选定出口 |

超时、达到上限仍不完整、格式无效、名称重复、IP 字面量和无法识别的协议均回退。可查看 `session.Forwarder` 的 `TlsSniConnections`、`HttpHostConnections` 和 `SniffFallbacks`。这些计数包含嗅探后拒绝的连接，跳过嗅探的连接不计入。自行组装 `TunForwarder` 时，返回 `OutboundPlan` 并提供 `ByDomain` 才会启用嗅探。原有返回 `Outbound` 的回调仍直接使用指定出口。

**名称由客户端提供，不能证明服务器身份。** 程序不解密 TLS，ECH 只能看到可能存在的外层名称。HTTPS 内的 Host、HTTP/2 头、QUIC 和同一连接的后续请求不会触发重新分流。对必须限制的目标应同时考虑 IP、进程及规则顺序。

## 仅支持 IPv4 TCP 的代理

以 Mint-Astrill 上的 TCP 代理为例，可以将完整配置的 `routing` 替换为下方对象。将示例地址替换为可用的代理和 DNS 服务器。要学习代理 DNS 的应答，请将实际 DNS 上游加入顶层 `trustedDnsServers`。

```json
{
  "outbounds": [
    { "name": "ASTRILL", "type": "socks5", "host": "192.0.2.20", "port": 1080,
      "capabilities": { "tcp4": true, "udp4": false, "tcp6": false, "udp6": false } }
  ],
  "dns": { "mode": "ProxyTcp", "server": "198.51.100.53" },
  "directApps": [],
  "rules": [{ "type": "MATCH", "outbound": "ASTRILL" }]
}
```

1. 白名单及继承优先。普通规则按原目标匹配，显式 `REJECT` 仍拒绝。要使用另一个 UDP 代理，可在 `MATCH` 前添加 `NETWORK` 规则。按地址族选择代理可用 `IP-CIDR`。这些规则同样会匹配 DNS，如需单独选代理，请将 `DST-PORT` 为 `53` 的规则排在前面。
2. 只有选中代理的 53 端口连接应用 `routing.dns`。省略或设为 `{"mode":"Observe"}` 时使用原协议和原服务器。`{"mode":"Reject"}` 拒绝代理 DNS。`ProxyTcp` 必须指定单播 IP，使用所选代理连接该 IP 的 TCP 53。原生 TCP DNS 保留字节流。每个 UDP 问题重新分流，独立建立一条 TCP 连接，按原目标回包。关联按实际服务器判断信任。
3. [UDP DNS 转 TCP](src/TunPilot.Dns/DnsTcpExchange.cs) 保留原查询，检查单问题 IN 报文、事务 ID、名称、类型和应答边界。UDP 应答上限默认 512 字节，EDNS 声明限制在 512 到 1232 字节，超出时只返回带 TC 的问题。无效报文或转发失败时没有直连重试。上游通过 TCP 传输明文 DNS。
4. 最后按实际出口协议与目标地址族检查能力。示例中代理 UDP 和 IPv6 业务将被拒绝，转换后的 DNS 使用 IPv4 TCP，可查询 AAAA。浏览器是否改用 TCP 取决于应用。修改能力与 DNS 转发策略可以重载。未进入 TUN 的流量不受策略约束，只有 IPv4 路由无法阻止 IPv6 绕行。程序不改系统 DNS，也不转换 DoH 或 DoT。

## DNS 解析、关联与域名分流

要使用 DNS 关联，应让应用的 DNS 查询和访问目标的连接都经过本次接管。上例的 `198.51.100.53` 是文档示例地址，请替换为可达的 DNS 服务器并确保它落在接管路由内。指定 `trustedDnsServers` 只限制从哪些服务器学习域名，**不会设置系统 DNS，也不会向这些地址重定向流量**。省略或传 `null` 时观察所有经过隧道的 TCP、UDP 53 端口，传 `[]` 关闭自动关联，仍可嗅探 TCP。建议明确指定可信服务器。

1. DNS 查询本身按进程、目标 IP、端口和协议分流。每条出口连接独立[跟踪问答](src/TunPilot.Dns/DnsFlowObserver.cs)，在写回本机前校验事务 ID、问题名、类型和类别。每条连接最多跟踪 64 个在途问题，有效期 10 秒。TCP 按消息长度重组，支持分段、合并和乱序返回的完整消息。
2. [解析器](src/TunPilot.Dns/DnsMessage.cs) 接受单问题 IN A、AAAA 查询，识别名称压缩和 CNAME 链。只使用成功且未截断的 Answer 中与原问题相关的地址。别名链和同组地址取最短 TTL，TTL 为零不建立关联。解析失败或不支持的消息照常转发。
3. [会话缓存](src/TunPilot.Dns/DnsAssociationCache.cs) 按目标 IP 保存原查询名，最多 4096 个地址，满时先淘汰最久未更新的地址。每个地址最多保留 8 个名称，超过后在已知关联到期前停止推断。用 `session.Dns.Lookup(ip)` 查看当前唯一有效的名称。未命中、已过期或同一 IP 有多个有效名称时返回 `null`，继续匹配进程、IP、端口、协议及兜底规则。
4. 新连接仍然优先匹配直连白名单，其余规则按配置顺序匹配。域名与 IP 同时参加判断，出口保持连接原目标 IP 和端口。普通规则不能授予直连。重载规则保留当前会话的关联，重新启动会话时使用空缓存。

缓存由同一会话的进程共享，能关联由系统解析服务代发的查询。共享地址、直接访问 IP 和未观测到的查询都可能使推断不准确。已有系统缓存、绕行 DNS、应用自带的 DoH 或 DoT 不会产生可见的明文问答。

### 主动查询

[DnsResolver](src/TunPilot.Dns/DnsResolver.cs) 向指定服务器发起查询。调用方提供出口连接器和已选出的出口，可按需传入关联缓存。以下方法接收一个 IPv4 或 IPv6 服务器端点，查询 A 记录。查询 AAAA 时改用 `AddressFamily.InterNetworkV6`。在接管期间用作上游时，连接器应绑定非本隧道的发送接口，避免递归进入本隧道。

```csharp
using System.Net;
using System.Net.Sockets;
using TunPilot.Core;
using TunPilot.Dns;

static Task<IReadOnlyList<IPAddress>> QueryAsync(IOutboundConnector connector, Outbound outbound,
    DnsAssociationCache cache, IPEndPoint server, CancellationToken stop)
{
    var resolver = new DnsResolver(connector, cache);
    return resolver.ResolveAsync("api.example.com", AddressFamily.InterNetwork,
        server, outbound, cancellationToken: stop);
}
```

每次主动查询都会访问指定上游，默认使用 UDP，收到截断应答时通过同一出口向同一服务器重试 TCP。指定 `tcpOnly: true` 可直接使用 TCP。无记录和域名不存在返回空列表，其他失败抛出异常。两种传输共用 10 秒超时。主动查询的服务器由调用方明确指定，`trustedDnsServers` 仅作用于转发器的自动观察。

## Wintun 网卡与会话

[WintunAdapter](src/TunPilot.Network/Windows/WintunAdapter.cs) 由 `TunPilot.Network` 提供。仅在 Windows 上使用，调用方用 `using` 管理句柄。

- `Create(name)` 创建临时网卡，`IsOwner` 为 `true`。创建前若发现同名网络接口会拒绝创建。请使用独立名称，避免多个进程同时创建同名网卡。
- `Open(name)` 只打开已有 Wintun 网卡。可以用 `Luid` 核对接口身份。释放打开句柄不移除网卡，创建句柄应存活到所有使用者退出。
- `StartSession()` 默认环形缓冲区容量为 4 MiB，可指定 128 KiB 到 64 MiB 之间的 2 的幂字节数。同一句柄已有活动会话时重复启动会抛出异常。`StopSession()` 可重复调用，停止后可再次启动。
- `Dispose()` 先恢复网络配置、结束会话，再关闭句柄。关闭创建句柄会移除网卡，保留驱动包。原生调用失败可通过 `Win32Exception.NativeErrorCode` 诊断。
- 服务端使用 `DisposeAsync()` 释放自有网卡。恢复网络并关闭句柄后，最多等待 10 秒让接口消失或确认只剩已断开且没有单播地址的 TunPilot 接口记录。等待超时会报告故障，不接管或删除同名设备。
- 强退或关闭大量 TCP 连接后 Windows 可能暂时保留上述断开记录。遇到这种同名记录，服务使用随机临时名创建新网卡。实际名称见状态文件的 `Adapter`。其他同名冲突仍拒绝启动。

### 配置地址、接管与恢复

在 Windows 测试虚拟机中以管理员身份运行。选择未使用的网段，先建立检查点。以下示例只接管一个测试网段，排除其中一个上游地址。实际应用应在配置生效期间读取和处理数据包。

```csharp
using System.Net;
using TunPilot.Network;

using var adapter = WintunAdapter.Create("TunPilot-Lab");
adapter.StartSession();
adapter.ConfigureNetwork(new TunNetworkConfiguration
{
    Addresses = [new TunAddress(IPAddress.Parse("192.0.2.1"), 30)],
    Routes = [IPNetwork.Parse("198.51.100.0/24")],
    ExcludedRoutes = [IPNetwork.Parse("198.51.100.3/32")],
    RouteMetric = 7
});
// 在此处理进入 TUN 的包。恢复后仍可在当前会话上重新配置。
adapter.RestoreNetwork();
```

[TunNetworkConfiguration](src/TunPilot.Network/TunNetworkConfiguration.cs) 只应用在本句柄创建且已启动会话的网卡上。`Open` 得到的句柄不能配置网络。单独调用 `StartSession()` 不会接管流量。

- `Addresses` 至少一个本地单播地址，每个地址族最多一个。IPv4 前缀长度为 1 至 32，IPv6 为 1 至 128。Windows 会添加对应的直连路由。只配置地址时可省略 `Routes`。直连网段与已有非默认路由重叠时，操作会在写入前失败。
- `Routes` 接受互不重叠的目的网段，每项都需要同地址族的本地地址。请勿重复指定网卡已直连的网段。`RouteMetric` 默认为 1，不含接口跃点数。
- 需要接管默认流量时，显式指定 `0.0.0.0/0` 或 `::/0`，双栈需同时指定两项。[路由规划器](src/TunPilot.Network/TunRoutePlan.cs) 将每条默认路由拆成两个 `/1`。原有 `/0` 保持不变，更具体的路由仍优先，例如局域网直连路由。请求的前缀或默认接管所需的 `/1` 已存在时，配置会失败。
- `ExcludedRoutes` 必须落在接管范围内，不能与网卡直连网段相交。用 `/32` 或 `/128` 排除已解析的上游 IP，可以避免上游连接再次进入 TUN。规划时从接管前缀中扣除绕行范围，在已有更具体路由的边界停止拆分。最多生成 4096 条路由。绕行保留原选路，原本不可达的地址仍不可达。上游地址或网络环境改变后应恢复并重新配置。

[Windows IP Helper 调用](src/TunPilot.Network/Windows/WindowsTunNetwork.cs) 通过网卡 LUID 增删临时条目，不向物理网卡写入路由。配置会等待地址进入 `Preferred` 状态，两个地址族共用 10 秒等待时间，之后才添加接管路由。`ConfigureNetwork` 的取消令牌只用于应用过程。

**恢复方式**

1. `RestoreNetwork()` 先逆序删除本次添加的路由，再删除地址，保留活动会话。`StopSession()` 和 `Dispose()` 也会自动尝试恢复。已恢复时重复调用不会再次删除条目。
2. 应用中途失败或取消时，库会回滚已成功的步骤。清理某一项失败时仍会尝试清理其余项，通过 `AggregateException` 报告错误。句柄未释放且 `HasNetworkChanges` 仍为 `true` 时可再次调用 `RestoreNetwork()` 重试未完成的项。恢复前不能再次应用配置。
3. 进程被强制结束时不会执行托管清理。所有变更都限定在临时网卡上，依靠 Windows 移除设备后撤销。在测试虚拟机中核对网卡消失、原路由恢复，如有残留或网络异常，恢复测试前的虚拟机检查点。

### 收发和解析 IP 包

方向以隧道程序为准。会话启动后，`TryReceivePacket(out var bytes)` 读出 Windows 发往隧道的一个包，队列为空时立即返回 `false`。`ReceivePacket(cancellationToken)` 会同步等待驱动事件，取消时抛出 `OperationCanceledException`，停止会话或释放网卡也会唤醒等待者。返回的数组由调用方持有，结束会话后仍然可读。

以下示例从已有会话读取一个包。首次看到一条出站连接时，可以把得到的 `ConnectionKey` 交给下文的 `WindowsRoutingMonitor.InspectAsync`。同一连接后续包应复用首次观测时间。读取会消耗队列中的包，示例不转发。

```csharp
using TunPilot.Network;

static ConnectionKey? ReadConnection(WintunAdapter adapter, CancellationToken cancellationToken)
{
    byte[] bytes = adapter.ReceivePacket(cancellationToken);
    return IpPacket.TryParse(bytes, out var packet)
        ? packet.GetOutboundConnection(DateTimeOffset.UtcNow)
        : null;
}
```

- [IpPacket.TryParse](src/TunPilot.Network/Packets/IpPacket.cs) 接受恰好一个三层包，不带以太网头。返回的只读视图引用输入缓冲区，使用期间不要修改原始数据。长度不符、头部截断或版本无效时返回 `false`。
- 支持 IPv4 选项长度、IPv6 逐跳选项、路由、分片、AH、目标选项扩展头，提供地址、协议、端口、ICMP/ICMPv6 类型和代码。TCP 和 UDP 的 `Payload` 从传输层头之后开始。未知协议保留原始载荷。实际分片只提供分片信息和片段数据，不重组、不提取端口。
- 无端口或任一端口为 0 时不生成连接键。IPv6 包头不携带本机接口作用域。遇到链路本地单播地址时，调用 `GetOutboundConnection` 需通过第二个参数 `ipv6InterfaceIndex` 提供对应的 IPv6 接口索引，否则返回 `null`。
- `SendPacket(byte[] packet)` 将一个完整的入站包写回 Windows 协议栈。发送前检查结构和 65535 字节上限。解析和发送都不校验或补算校验和，构造或改写包时由调用方处理。发送环已满时抛出 `Win32Exception`，错误码为 111（`ERROR_BUFFER_OVERFLOW`）。

### 在 Windows 11 x64 测试虚拟机中验证

**仅在测试虚拟机内运行以下步骤。最后一项测试会短暂中断虚拟机的其他连接，请使用虚拟机控制台或 PowerShell Direct。** 先建立检查点，从 [Wintun 官网](https://www.wintun.net/) 获取 0.14.1 压缩包，放到仓库根目录的 `artifacts/wintun-0.14.1.zip`。在虚拟机的管理员 PowerShell 中从仓库根目录执行。

```powershell
$ErrorActionPreference = 'Stop'
$zip = 'artifacts/wintun-0.14.1.zip'
$sha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $sha256) { throw 'Wintun SHA-256 mismatch' }
Expand-Archive -LiteralPath $zip -DestinationPath artifacts/wintun-sdk -Force
$app = 'artifacts/InspectWintun'
dotnet publish examples/InspectWintun.cs -c Release --self-contained false -o $app
if ($LASTEXITCODE) { throw 'Publish failed' }
Copy-Item artifacts/wintun-sdk/wintun/bin/amd64/wintun.dll $app
Copy-Item artifacts/wintun-sdk/wintun/LICENSE.txt "$app/Wintun-LICENSE.txt"
& "$app/InspectWintun.exe" --verify-packets
if ($LASTEXITCODE) { throw 'Wintun verification failed' }
& "$app/InspectWintun.exe" --verify-takeover
if ($LASTEXITCODE) { throw 'Traffic takeover verification failed' }
```

### 在虚拟机中验证双栈转发

完成上面的压缩包校验和解压后，在同一台虚拟机的管理员 PowerShell 中执行。可以独立运行这一项，无需先执行 `--verify-takeover`。

```powershell
$ErrorActionPreference = 'Stop'
$app = 'artifacts/InspectForwarding'
dotnet publish examples/InspectForwarding.cs -c Release --self-contained false -o $app
if ($LASTEXITCODE) { throw 'Publish failed' }
Copy-Item artifacts/wintun-sdk/wintun/bin/amd64/wintun.dll $app
Copy-Item artifacts/wintun-sdk/wintun/LICENSE.txt "$app/Wintun-LICENSE.txt"
& "$app/InspectForwarding.exe" --verify-forwarding
if ($LASTEXITCODE) { throw 'Forwarding verification failed' }
```

[转发验证程序](examples/InspectForwarding.cs) 只使用虚拟机内的临时网卡和回环服务，无需公网或代理账号。请确保 `192.0.2.0/30`、`2001:db8:5::/126`、`198.51.100.0/24`、`2001:db8:7::/120` 可用。第二张网卡模拟上游网络，接管网卡只引入到 `198.51.100.2` 和 `2001:db8:7::2` 的主机路由。程序不接管默认流量。

1. 将本进程完整路径加入白名单，核对直连经上游网卡到达响应服务。重载规则关闭白名单，在空闲超时前重新绑定原 UDP 端口，核对同一五元组及其他新连接改经本机 SOCKS5 测试端点。
2. 每个出口分别验证双栈 TCP 的双向大载荷和半关闭，以及 UDP 的三个不同长度数据报（含空数据报）。测试端会核对 SOCKS5 命令、目标、UDP 封装和控制连接关闭。
3. 核对 `REJECT`、四条直连、四条代理和直连独占上游路径。停止时等待全部连接退出并恢复配置。退出码 0 表示通过。出现异常时核对两张临时网卡及主机路由已消失，必要时恢复虚拟机检查点。

### 可选的 IPv4 公网转发验证

仅在有检查点的测试虚拟机中以管理员身份运行。[公网验证程序](examples/InspectPublicForwarding.cs) 会访问 Cloudflare 的 HTTPS 和 STUN 服务，需要一个虚拟机可达、同时支持无认证 `CONNECT` 和 `UDP ASSOCIATE` 的 SOCKS5 上游。请在当前终端把上游 IP 和端口分别赋给 `$proxyIp` 和 `$proxyPort`。宿主机回环地址上监听的代理无法直接通过虚拟机的 `127.0.0.1` 访问。

按前文校验并解压 Wintun 后，从仓库根目录执行。测试期间请避免其他应用访问这两个目的 IP，确保 `192.0.2.0/30` 可用。

```powershell
$ErrorActionPreference = 'Stop'
$app = 'artifacts/InspectPublicForwarding'
dotnet publish examples/InspectPublicForwarding.cs -c Release --self-contained false -o $app
if ($LASTEXITCODE) { throw 'Publish failed' }
Copy-Item artifacts/wintun-sdk/wintun/bin/amd64/wintun.dll $app
Copy-Item artifacts/wintun-sdk/wintun/LICENSE.txt "$app/Wintun-LICENSE.txt"
& "$app/InspectPublicForwarding.exe" --verify-public $proxyIp $proxyPort
if ($LASTEXITCODE) { throw 'Public forwarding verification failed' }
```

1. 接管前先连接 `1.1.1.1:443`，以 `cloudflare-dns.com` 为服务器名校验证书和 HTTPS 查询结果，确认 `stun.cloudflare.com` 的 A 记录包含测试地址。随后向 `162.159.207.0:3478` 发送两次 STUN Binding 请求，核对响应来源、随机事务 ID 和映射地址属性。普通 UDP 53 查询可能由本地 DNS 代理应答，无法单独证明公网 UDP 可达。
2. 仅向临时 Wintun 网卡添加这两个目标的 `/32` 路由。白名单启用时走 `DIRECT`，关闭白名单并重载规则后走 SOCKS5。每轮新建 TCP 连接和 UDP 套接字，核对源地址和每种协议的出口增量。两个出口各应建立两条连接，失败数为零。
3. 停止会话、释放网卡，再次检查原源地址和公网响应。接管前失败时先检查虚拟机网络和目标服务。若上游网络还有 NAT 或其他 TUN，`DIRECT` 表示 TunPilot 直接连接目标，两个出口可能共享公网地址。此项不加入默认测试。

### 在虚拟机中验证 v0.8 公网域名分流

沿用上一节发布的程序和 SOCKS5 上游。仅在管理员测试虚拟机内执行，还需确保 `198.51.100.0/24` 可用，能访问 `1.0.0.1:443`。此模式显式关闭 TCP 嗅探，单独验证 DNS 关联。测试期间避免其他程序访问测试 IP。无需更改系统 DNS。

```powershell
& "$app/InspectPublicForwarding.exe" --verify-domains $proxyIp $proxyPort
if ($LASTEXITCODE) { throw 'Public DNS routing verification failed' }
```

1. 先验证接管前的 HTTPS 和 STUN。接管网卡添加到两个公网目标和 `198.51.100.53` 的三条主机路由。缓存为空时，两个公网目标均应被 `IP-CIDR` 拒绝。
2. 开启验证进程白名单。通过 UDP 53 查询 `one.one.one.one` 的 A 和 AAAA，通过 TCP 53 查询 `stun.cloudflare.com` 的 A。第二张临时网卡将这三次查询交给机内回环转发端，原始 DNS 消息通过验证证书的 HTTPS 发送到 `cloudflare-dns.com` 的 `1.0.0.1`。查询客户端与会话不共享缓存。程序核对公网答案包含目标地址，且接管会话已关联全部返回地址。
3. 白名单开启时 HTTPS 和 STUN 都直连。关闭白名单后，仅 `DOMAIN` 和 `DOMAIN-SUFFIX` 能让两个目标进入 SOCKS5。随后将两条域名规则改为拒绝，并将本进程的后续规则设为代理，验证 TCP 和 UDP 均被拒绝。
4. 预期 `DIRECT=5`（3 次 DNS 与 2 条业务连接）、`SOCKS5=2`、`failed=0`。TCP SYN 可能重试，拒绝计数可多于四次。停止后两张临时网卡应消失，原路径的 HTTPS 和 STUN 再次通过。AAAA 查询只验证 IPv6 地址解析和关联，公网应用连接使用 IPv4。

### 在虚拟机中验证 v0.9 公网 SNI 和 Host 分流

仅在已建立检查点的测试虚拟机管理员终端执行。按前文发布 [InspectPublicForwarding](examples/InspectPublicForwarding.cs)，准备支持无认证 `CONNECT` 的 SOCKS5 上游。确保 `192.0.2.0/30` 可用，测试期间避免其他程序访问 `1.1.1.1`。可以独立运行此模式。

```powershell
$app = 'artifacts/InspectPublicForwarding'
& "$app/InspectPublicForwarding.exe" --verify-sniffing $proxyIp $proxyPort
if ($LASTEXITCODE) { throw 'Public SNI and Host routing verification failed' }
```

1. 接管前固定连接 `1.1.1.1`。443 端口以 `cloudflare-dns.com` 为服务器名，校验证书、HTTP 200 和公网 DNS 答案。80 端口请求 `http://one.one.one.one/cdn-cgi/trace`，核对 301 指向同一主机和路径的 HTTPS URL，不跟随重定向。
2. 仅添加 `1.1.1.1/32` 主机路由，关闭 DNS 自动关联。白名单优先于两条拒绝规则，两条连接均直连。关闭白名单并重载后，只有 SNI 命中 `DOMAIN`、Host 命中 `DOMAIN-SUFFIX` 才能走 SOCKS5。每次核对应用源地址、响应、嗅探计数、出口及空缓存。
3. 改用 IP 字面量 Host，验证回退到 `IP-CIDR` 拒绝。随后重载为域名拒绝、IP 走代理，验证两种请求均收到 TCP 复位，没有新出口。单次请求各建立一条连接时应为 `DIRECT=2 SOCKS5=2 REJECT=3 SNI=2 Host=2 fallback=1 failed=0`。
4. 停止后原路径的 HTTPS 和 HTTP 再次通过。异常退出时核对临时网卡及主机路由已消失，必要时恢复检查点。此项使用 IPv4 公网，不加入默认测试。

### 网卡、收发与接管验证说明

[验证程序](examples/InspectWintun.cs) 使用随机网卡名连续验证两轮。每轮检查按名打开后 LUID 一致、Windows 接口随会话启停和重启改变状态、释放后网卡消失且再次打开返回 `ERROR_NOT_FOUND`。退出码 0 表示两轮通过。仅验证生命周期时改用 `--verify`。没有指定有效选项时不会加载驱动。

`--verify-packets` 通过 `ConfigureNetwork` 配置 `192.0.2.1/30` 和 `2001:db8:5::1/126`，系统会生成对应的直连路由。请选择未占用这些网段的双栈测试虚拟机。程序让 Windows 选择源地址，在 IPv4 和 IPv6 上分别验证以下行为。

- 捕获 UDP 数据报，核对五元组和随机载荷，交换地址与端口写回网卡，由原套接字验证回包。
- 捕获 TCP SYN 并核对五元组，随后取消连接尝试。
- 捕获带随机载荷的 ICMP 或 ICMPv6 Echo 请求，构造应答后写回网卡，由 `Ping` 核对结果。

双栈验证后还会检查取消读取。释放临时网卡时一并清理地址和对应路由。

`--verify-takeover` 第一轮接管 `198.51.100.0/24`、`2001:db8:6::/120`，第二轮接管双栈默认流量。两轮都排除 `198.51.100.3/32`、`2001:db8:6::3/128`，向 `198.51.100.2` 和 `2001:db8:6::2` 发送测试包，重复上述 UDP、TCP 和 ICMP 验证。程序还核对绕行地址及另一半地址空间的 `100.64.0.9`、`fd00:6::9` 的选路，不向这些地址发包。第一轮显式恢复，第二轮停止会话。网卡释放前检查测试地址已消失、探测目的的源地址选择与接管前一致。测试环境应避免已有 VPN 或其他更具体的路由覆盖探测地址。

[原生接口](src/TunPilot.Network/Windows/WintunNative.cs) 只从程序目录加载与进程架构匹配的 `wintun.dll`。其他架构请使用压缩包内对应的 DLL。验证程序不修改默认路由、系统代理、DNS 或防火墙。若需移除首次安装的驱动包或异常退出后有设备残留，可恢复测试前的虚拟机检查点。

## Windows 连接归属与模拟分流

应用默认参与分流，仅白名单软件及允许跟随的子孙进程直连。无法确认归属时，域名、IP、端口、协议和兜底规则仍然生效。

[WindowsRoutingMonitor](src/TunPilot.Service/WindowsRoutingMonitor.cs) 组装进程监视器、连接归属解析器和现有分流引擎。在 Windows 服务端代码中，可对已经观测到的一条本机出站连接做如下查询。`local` 和 `remote` 均为 `IPEndPoint`，`observedAt` 为首次观测时的 `DateTimeOffset`。监视器适合复用，结束时通过 `await using` 释放。

```csharp
using System.Net.Sockets;
using TunPilot.Network;
using TunPilot.Routing;
using TunPilot.Service;

var engine = RoutingEngine.FromFile("examples/routing.json");
await using var monitor = new WindowsRoutingMonitor(engine);
var key = new ConnectionKey(ProtocolType.Tcp, local.Address, local.Port,
    remote.Address, remote.Port, observedAt);
var (owner, decision) = await monitor.InspectAsync(key);
Console.WriteLine($"{monitor.Mode} {owner.Status}，{owner.Reason}");
Console.WriteLine($"{decision.Source} → {decision.Outbound.Name}，{decision.Reason}");
```

- **进程监视**会先订阅 ETW 启动和退出通知，再通过 Tool Help 获取完整快照，按创建时间建立进程树。默认每 5 秒重新校准。ETW 无权限或会话中断时，`Mode` 为 `SnapshotsOnly`，可通过 `EventError` 查看原因。周期快照失败时保留上一份完整进程树，错误见 `SnapshotError`。首次快照失败会释放订阅并抛出异常。
- **实时身份校验**使用同一句柄读取创建时间和程序路径。首次连接早于进程通知时会按需校准。未观察到的短命父进程可能无法恢复，遇到这种情况不会推测继承关系。
- **TCP** 按协议、本地地址及端口、远端地址及端口匹配 IPv4 或 IPv6 连接。仅接受握手中或已建立的连接，排除监听和关闭状态。
- **UDP** 仅能确认端点的绑定进程。查询同时检查具体地址和通配地址，保留 IPv6 作用域。多个匹配项一律视为歧义，无法借助远端地址区分共享端口。绑定进程不能证明每个数据报的实际发送者。
- **缓存**按五元组和首次观测时间区分连接，默认有效期 250 毫秒，最多 4096 项。只缓存已核实的进程身份，命中后仍核对存活状态和创建时间。重复查询同一条连接可复用 `key`，端口复用后的新连接必须使用新的首次观测时间。调用 `ReloadJson` 或 `ReloadFile` 后再次查询会按新规则决策。

`owner.Status` 与 `decision.Source` 分别描述归属和路由决策。只有 `Resolved` 会向规则引擎提供进程快照，并且必须满足进程创建时间不晚于绑定时间、绑定时间不晚于首次观测时间。其他状态包括 `NotFound`、`Ambiguous`、`AccessDenied`、`ProcessExited`、`IdentityMismatch`、`Unsupported` 和 `QueryFailed`。这些状态不传递候选进程名和路径，避免误命中白名单。调用方已知域名时可传给 `InspectAsync` 的 `domain` 参数。显式域名优先，未传时可由构造函数的可选 `dns` 缓存为目标端口非 53 的连接补全域名。

### 可选的 Windows 手动回环验证

保持 FlClash 和现有 TUN 运行，在仓库根目录执行以下命令。仅第一条用于编译，第二条才会启动[回环示例](examples/InspectLoopback.cs)。

```powershell
dotnet build examples/InspectLoopback.cs
dotnet run --file examples/InspectLoopback.cs
```

示例在本机回环地址建立临时 TCP 连接并绑定 UDP 端点，支持 IPv6 时也会检查 IPv6。UDP 使用模拟远端，不发送数据报。预期各行显示 `Resolved`、`当前进程=True` 和规则选出的出口。若无法确认当前进程，程序会输出原因并返回非零退出码。`EventsAndSnapshots` 表示 ETW 已启动，普通账号也可在 `SnapshotsOnly` 模式下完成验证。

示例正常结束时会关闭套接字、定时器和自己的 ETW 会话，不修改代理、路由、DNS 或防火墙，无需恢复网络设置。请勿将本机诊断数据提交到仓库。

## 试用分流规则

[示例配置](examples/routing.json) 包含两个直连软件、八种普通规则和两个使用文档示例地址的 SOCKS5 出口。构建后，在仓库根目录执行以下命令可以验证白名单继承和普通分流。

```powershell
dotnet test TunPilot.sln --no-build --filter FullyQualifiedName~Example
```

在引用 `TunPilot.Core`、`TunPilot.Network` 和 `TunPilot.Routing` 的 C# 代码中，可以模拟同一个程序由启动器拉起和独立启动两种情况。示例以仓库根目录为工作目录。

```csharp
using System;
using System.Net.Sockets;
using TunPilot.Core;
using TunPilot.Network;
using TunPilot.Routing;

var engine = RoutingEngine.FromFile("examples/routing.json");
var tree = new ProcessTree();
var launcher = new ProcessIdentity(100, DateTimeOffset.UnixEpoch);
var child = new ProcessIdentity(200, launcher.StartTime.AddSeconds(1));
var standalone = new ProcessIdentity(300, launcher.StartTime.AddSeconds(2));
tree.Start(launcher, processPath: @"C:\Tools\launcher.exe");
tree.Start(child, "worker.exe", parent: launcher);
tree.Start(standalone, "worker.exe");
tree.Exit(launcher);

foreach (var id in new[] { child, standalone })
{
    var connection = new ConnectionMetadata(ProtocolType.Tcp, 80,
        domain: "other.example", process: tree.Find(id));
    var decision = engine.Route(connection);
    Console.WriteLine($"{decision.Source} → {decision.Outbound.Name}，{decision.Reason}");
}
```

第一条连接输出 `InheritedDirectApp → DIRECT` 和祖先路径，第二条输出 `Rule → DEFAULT` 和兜底原因。若独立启动的程序访问 `api.example.com`，则命中 `rules[2]` 的域名后缀规则，选择 `LAB`。访问 `blocked.example.com` 会先命中 `rules[0]`，选择 `REJECT`。

## 直连白名单与子进程

1. 先查 `directApps` 中当前程序的启用条目。同一程序同时匹配时，完整路径 `PROCESS-PATH` 优先于文件名 `PROCESS-NAME`。文件名匹配适用于所有同名程序，建议优先配置完整路径。
2. 当前程序未命中时，从父进程逐级向上查找，使用最近一个允许跟随的祖先。子进程和多级后代均可继承。白名单命中后立即选择 `DIRECT`，优先于普通规则中的 `REJECT`。
3. 无白名单命中或无法识别连接所属进程时，按 `rules` 顺序分流。未命中普通条件的连接走最后一条 `MATCH` 指定的代理。

`directApps` 可省略或设为 `[]`。每项必填 `type` 和 `value`，仅接受下表中的两种进程匹配方式。`enabled` 和 `includeDescendants` 均为布尔值，默认 `true`。关闭 `enabled` 会忽略该项，关闭 `includeDescendants` 只允许该项匹配程序自身。大小写和斜杠统一后，同类条目不能重复。

调用方按启动顺序用 `ProcessTree.Start` 登记进程。`ProcessIdentity` 用 PID 和创建时间共同标识实例。登记时若找不到父进程或身份不符，子进程不会从该父进程继承直连。`Exit` 移除活动实例，已确认的后代仍保留祖先快照。`Find` 只返回身份一致的活动实例，PID 复用不会把旧权限转给新程序。

只需匹配当前程序时，可向 `ConnectionMetadata` 提供 `processName` 或 `processPath`。同时提供时，文件名必须一致。需要继承时，传入 `process` 快照，不再单独指定名称或路径。

`RoutingDecision.Source` 为 `Rule` 时，`RuleIndex` 对应 `rules`。来源为 `DirectApp` 或 `InheritedDirectApp` 时，下标对应 `directApps`。下标均从 0 开始。`AncestorDepth` 表示上溯层数，父进程为 1，祖父进程为 2，未继承时为 0。

## 配置约定

**从 v0.1 迁移时**，将直连软件从 `rules` 移到 `directApps`，去掉这些条目的 `outbound`。删除或改写其他指向 `DIRECT` 的规则，并将 `MATCH` 改为代理出口。旧配置若仍允许普通规则直连或默认拒绝，加载会失败。

- `outbounds` 至少定义一个代理。每项必须指定唯一的 `name`、`type`（当前支持 `socks5`）、`host`（域名或 IP 地址）和整数 `port`（1 到 65535）。出口名不区分大小写，不能覆盖内置的 `DIRECT` 和 `REJECT`。
- 每个代理可选填 `capabilities`，例如 `{"tcp4":true,"udp4":false,"tcp6":false,"udp6":false}`。四个布尔值分别限制最终目标的协议和地址族。省略整个对象沿用尝试建连的行为，显式禁用时连接器不会连接上游。
- `rules` 按数组顺序匹配，首条命中生效。每条规则通过 `outbound` 引用代理出口或 `REJECT`。仅最后一条使用 `MATCH`，必须显式指定已定义的代理。
- JSON 字段名区分大小写，重复或未知字段会导致加载失败。`type` 不区分大小写。除 `MATCH` 外，每条规则都需要字符串 `value`。

| 规则类型 | 匹配方式 |
| --- | --- |
| `PROCESS-NAME` | 完整文件名，忽略大小写。只提供进程路径时从路径提取文件名 |
| `PROCESS-PATH` | 完整 Windows 盘符路径或 UNC 路径，忽略大小写，统一斜杠方向 |
| `DOMAIN` | 完整域名，统一国际化域名、大小写和末尾的点 |
| `DOMAIN-SUFFIX` | 根域及子域。例如 `example.com` 匹配 `a.example.com`，排除 `notexample.com` |
| `IP-CIDR` | 同一地址族的 IPv4 或 IPv6 网段，主机位须为零。单个地址使用 `/32` 或 `/128` |
| `DST-PORT` | 单个目标端口，例如 `"443"`，范围为 1 到 65535 |
| `NETWORK` | `TCP` 或 `UDP`，忽略大小写 |
| `MATCH` | 接收所有剩余连接，省略 `value` |

连接必须包含 TCP 或 UDP 协议、目标端口，以及目标 IP 和域名中的至少一项。缺少某项信息时跳过依赖该信息的规则。例如只提供域名时会跳过 `IP-CIDR`，只拿到 TUN 包时会跳过域名规则。

使用 `FromJson` 可从字符串创建引擎。调用 `ReloadFile` 或 `ReloadJson` 时，引擎会先校验并编译完整配置，再一次性替换白名单、普通规则和出口。后续 `Route` 调用按新配置重新判断继承，已返回的决策不变。读取失败会抛出文件访问异常，配置错误会抛出 `JsonException`，可通过 `Path` 定位出错字段。失败后继续使用上一份有效配置。重载由调用方触发，没有后台文件监控。

## 项目布局

下表描述各项目的职责。

| 项目 | 职责 |
| --- | --- |
| [TunPilot.Desktop](src/TunPilot.Desktop/) | Windows 桌面端，编辑配置、展示状态 |
| [TunPilot.Cli](src/TunPilot.Cli/) | 本机命令行控制、状态观察、配置检查和运行诊断 |
| [TunPilot.Service](src/TunPilot.Service/) | Windows 服务与控制台，校验配置，组装进程监视、连接归属、分流与出口，管理转发和状态 |
| [TunPilot.IPC](src/TunPilot.IPC/) | 独立的命名管道客户端、协议和消息契约 |
| [TunPilot.Core](src/TunPilot.Core/) | 跨模块共享的领域类型和抽象 |
| [TunPilot.Network](src/TunPilot.Network/) | Wintun、双栈地址与路由、接管与恢复、IP 包收发、TCP/UDP 转发、TLS SNI 和 HTTP Host 嗅探、出口接口选择、Windows 进程监视和连接归属 |
| [TunPilot.Routing](src/TunPilot.Routing/) | 分流配置校验、白名单及继承判断、规则匹配与出站决策 |
| [TunPilot.Dns](src/TunPilot.Dns/) | 接管前解析代理域名，主动查询 DNS，跟踪问答并按 TTL 关联域名与地址 |
| [TunPilot.Proxy](src/TunPilot.Proxy/) | DIRECT 和无认证 SOCKS5 的 TCP 连接及 UDP 关联 |
| [TunPilot.Tests](tests/TunPilot.Tests/) | 核心模块、服务配置、生命周期和运行状态的自动化测试 |

桌面端和命令行客户端各自只引用 IPC。服务端引用 IPC、Core 和四个功能模块。Network、Routing、Dns、Proxy 分别依赖 Core，彼此独立。Core 和 IPC 均无项目依赖。

## 开发约定

共享编译选项见 [Directory.Build.props](Directory.Build.props)。新增模块或修改引用时，请同步检查[仓库协作约定](AGENTS.md)和上表。日常测试应能离线运行。项目虚拟机内可以自动安装驱动和执行真实网络联调，涉及宿主机网络变更的步骤由用户手动执行。
