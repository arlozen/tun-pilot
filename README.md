# TunPilot

TunPilot 是一个面向 Windows 的 TUN 分流管理器项目。目标是让用户按进程、域名或目标地址配置规则，为连接选择直连、指定代理或拒绝。

**v0.2 默认分流，仅白名单软件及允许跟随的子孙进程直连。** 给定 JSON 配置、模拟连接和可选的进程快照，引擎会返回决策来源、命中条目、继承层数、原因和出口。

当前版本只做离线决策。桌面端与服务端仍为类库，不会读取系统进程、查询 DNS、建立代理连接或接管 TUN。

## 构建与测试

准备 .NET 10 SDK，在仓库根目录执行以下命令。首次还原需要能访问 NuGet 包源或已有相应的本地缓存。

```powershell
dotnet restore TunPilot.sln
dotnet build TunPilot.sln --no-restore
dotnet test TunPilot.sln --no-build
```

可以直接用 IDE 打开 [TunPilot.sln](TunPilot.sln)。xUnit 测试使用本地配置和模拟连接，构建与测试不需要管理员权限、虚拟网卡、VPN 账号或正在运行的代理。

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

连接必须包含 TCP 或 UDP 协议、目标端口，以及目标 IP 和域名中的至少一项。缺少某项信息时跳过依赖该信息的规则。例如只提供域名时会跳过 `IP-CIDR`。UDP 和 IPv6 可参与规则匹配，实际转发能力尚未实现。

使用 `FromJson` 可从字符串创建引擎。调用 `ReloadFile` 或 `ReloadJson` 时，引擎会先校验并编译完整配置，再一次性替换白名单、普通规则和出口。后续 `Route` 调用按新配置重新判断继承，已返回的决策不变。读取失败会抛出文件访问异常，配置错误会抛出 `JsonException`，可通过 `Path` 定位出错字段。失败后继续使用上一份有效配置。重载由调用方触发，没有后台文件监控。

## 项目布局

下表描述各项目的职责。

| 项目 | 职责 |
| --- | --- |
| [TunPilot.Desktop](src/TunPilot.Desktop/) | Windows 桌面端，编辑配置、展示状态 |
| [TunPilot.Service](src/TunPilot.Service/) | Windows 后台服务，管理组件生命周期并组装依赖 |
| [TunPilot.IPC](src/TunPilot.IPC/) | 桌面端与服务端之间的消息和通信契约 |
| [TunPilot.Core](src/TunPilot.Core/) | 跨模块共享的领域类型和抽象 |
| [TunPilot.Network](src/TunPilot.Network/) | 进程树维护，后续负责 TUN 设备和网络流量处理 |
| [TunPilot.Routing](src/TunPilot.Routing/) | 分流配置校验、白名单及继承判断、规则匹配与出站决策 |
| [TunPilot.Dns](src/TunPilot.Dns/) | DNS 解析、缓存和域名关联 |
| [TunPilot.Proxy](src/TunPilot.Proxy/) | 代理上游连接和出站转发 |
| [TunPilot.Tests](tests/TunPilot.Tests/) | 核心模块和通信契约的自动化测试 |

桌面端只引用 IPC。服务端引用 IPC、Core 和四个功能模块。Network、Routing、Dns、Proxy 分别依赖 Core，彼此独立。Core 和 IPC 均无项目依赖。

## 开发约定

共享编译选项见 [Directory.Build.props](Directory.Build.props)。新增模块或修改引用时，请同步检查[仓库协作约定](AGENTS.md)和上表。真实网络联调由用户手动执行，日常测试应能离线运行。
