# TunPilot

TunPilot 是一个面向 Windows 的 TUN 分流管理器项目。目标是让用户按进程、域名或目标地址配置规则，为连接选择直连、指定代理或拒绝。

**当前阶段为解决方案骨架。** 仓库只包含项目定义、引用关系和开发约定。桌面端与服务端暂时都编译为类库，尚无可运行程序、图形界面或网络处理逻辑。

## 构建与测试

准备 .NET 10 SDK，在仓库根目录执行以下命令。首次还原需要能访问 NuGet 包源或已有相应的本地缓存。

```powershell
dotnet restore TunPilot.sln
dotnet build TunPilot.sln --no-restore
dotnet test TunPilot.sln --no-build
```

可以直接用 IDE 打开 [TunPilot.sln](TunPilot.sln)。测试项目已接入 xUnit，当前没有测试用例。构建与测试不需要管理员权限、虚拟网卡、VPN 账号或正在运行的代理。

## 项目布局

下表描述各项目后续承载的职责。

| 项目 | 职责 |
| --- | --- |
| [TunPilot.Desktop](src/TunPilot.Desktop/) | Windows 桌面端，编辑配置、展示状态 |
| [TunPilot.Service](src/TunPilot.Service/) | Windows 后台服务，管理组件生命周期并组装依赖 |
| [TunPilot.IPC](src/TunPilot.IPC/) | 桌面端与服务端之间的消息和通信契约 |
| [TunPilot.Core](src/TunPilot.Core/) | 跨模块共享的领域类型和抽象 |
| [TunPilot.Network](src/TunPilot.Network/) | TUN 设备和网络流量处理 |
| [TunPilot.Routing](src/TunPilot.Routing/) | 规则匹配与出站决策 |
| [TunPilot.Dns](src/TunPilot.Dns/) | DNS 解析、缓存和域名关联 |
| [TunPilot.Proxy](src/TunPilot.Proxy/) | 代理上游连接和出站转发 |
| [TunPilot.Tests](tests/TunPilot.Tests/) | 核心模块和通信契约的自动化测试 |

桌面端只引用 IPC。服务端引用 IPC、Core 和四个功能模块。Network、Routing、Dns、Proxy 分别依赖 Core，彼此独立。Core 和 IPC 均无项目依赖。

## 开发约定

共享编译选项见 [Directory.Build.props](Directory.Build.props)。新增模块或修改引用时，请同步检查[仓库协作约定](AGENTS.md)和上表。真实网络联调由用户手动执行，日常测试应能离线运行。
