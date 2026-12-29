#:property TargetFramework=net10.0-windows
#:property PublishAot=false
#:project ../src/TunPilot.Service/TunPilot.Service.csproj

using System.Net;
using System.Net.Sockets;
using TunPilot.Network;
using TunPilot.Routing;
using TunPilot.Service;

// 手动验证时只使用本机回环端点，不连接示例中的代理服务器。
var engine = RoutingEngine.FromFile("examples/routing.json");
await using var monitor = new WindowsRoutingMonitor(engine);
Console.WriteLine($"进程监视模式 {monitor.Mode}");
if (monitor.EventError is { } error)
    Console.WriteLine(error.Message);

foreach (var address in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
{
    if (address.AddressFamily == AddressFamily.InterNetworkV6 && !Socket.OSSupportsIPv6)
        continue;

    using var listener = new TcpListener(address, 0);
    listener.Start();
    using var client = new TcpClient(address.AddressFamily);
    await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
    using var server = await listener.AcceptTcpClientAsync();
    var local = (IPEndPoint)client.Client.LocalEndPoint!;
    var remote = (IPEndPoint)client.Client.RemoteEndPoint!;
    await Inspect(new ConnectionKey(ProtocolType.Tcp, local.Address, local.Port, remote.Address, remote.Port));

    using var udp = new UdpClient(new IPEndPoint(address, 0));
    var endpoint = (IPEndPoint)udp.Client.LocalEndPoint!;
    // UDP 只需绑定本地端点，用模拟远端执行决策，不发送数据。
    await Inspect(new ConnectionKey(ProtocolType.Udp, endpoint.Address, endpoint.Port, address, 443));
}

async Task Inspect(ConnectionKey connection)
{
    var (owner, decision) = await monitor.InspectAsync(connection);
    bool self = owner.Process?.Identity.ProcessId == Environment.ProcessId;
    Console.WriteLine($"{connection.LocalAddress.AddressFamily} {connection.Protocol} {owner.Status} " +
        $"当前进程={self} {decision.Source} → {decision.Outbound.Name}，{owner.Reason}");
    if (!self)
        Environment.ExitCode = 1;
}
