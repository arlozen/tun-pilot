#:property TargetFramework=net10.0-windows
#:property PublishAot=false
#:project ../src/TunPilot.Service/TunPilot.Service.csproj

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using TunPilot.Core;
using TunPilot.Network;
using TunPilot.Proxy;
using TunPilot.Routing;
using TunPilot.Service;

using var identity = WindowsIdentity.GetCurrent();
if (args is not ["--verify-forwarding"] ||
    !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
{
    Console.Error.WriteLine("仅在测试虚拟机的管理员终端运行 InspectForwarding.exe --verify-forwarding。");
    return 2;
}

try
{
    await VerifyAsync();
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine($"{error.GetType().Name}，{error.Message}");
    return 1;
}

static async Task VerifyAsync()
{
    var v4 = IPAddress.Parse("198.51.100.2");
    var v6 = IPAddress.Parse("2001:db8:7::2");
    var client4 = IPAddress.Parse("192.0.2.1");
    var client6 = IPAddress.Parse("2001:db8:5::1");
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
    using var proxy = new TcpListener(IPAddress.Loopback, 0);
    using var tcp = new TcpListener(IPAddress.Loopback, 0);
    using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
    proxy.Start();
    tcp.Start();
    int proxyPort = ((IPEndPoint)proxy.LocalEndpoint).Port;
    int tcpPort = ((IPEndPoint)tcp.LocalEndpoint).Port;
    int udpPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;

    // 第二张网卡模拟原有上游网段，主网卡稍后用更具体的主机路由接管同一个目标。
    // 只有 DIRECT 套接字确实从原接口发出，第二张网卡才能收到并交给回环测试服务。
    using var upstream = WintunAdapter.Create($"TunPilot-Verify-Net-{Guid.NewGuid():N}");
    upstream.StartSession();
    upstream.ConfigureNetwork(new TunNetworkConfiguration
    {
        Addresses = [new(IPAddress.Parse("198.51.100.1"), 24), new(IPAddress.Parse("2001:db8:7::1"), 120)]
    }, timeout.Token);
    var peer = new TunForwarder((key, _) => ValueTask.FromResult(
        (key.RemoteAddress.Equals(v4) || key.RemoteAddress.Equals(v6)) &&
        key.RemotePort == (key.Protocol == ProtocolType.Tcp ? tcpPort : udpPort)
            ? Outbound.Direct : Outbound.Reject), new TestDestination());
    var serving = peer.RunAsync(upstream, timeout.Token);
    try
    {
        using var tunnel = WintunAdapter.Create($"TunPilot-Verify-App-{Guid.NewGuid():N}");
        tunnel.StartSession();
        var config = new TunNetworkConfiguration
        {
            Addresses = [new(client4, 30), new(client6, 126)],
            Routes = [new(v4, 32), new(v6, 128)]
        };
        var engine = RoutingEngine.FromJson(Rules(proxyPort, direct: true));
        var options = new ForwardingOptions { UdpIdleTimeout = TimeSpan.FromSeconds(2) };
        var session = await WindowsForwardingSession.StartAsync(tunnel, config, engine, options, timeout.Token);
        var forwarding = session.Forwarder;
        await using (session)
        {
            try
            {
                int? previousPort = null;
                foreach (bool direct in new[] { true, false })
                {
                    if (!direct)
                    {
                        engine.ReloadJson(Rules(proxyPort, direct: false));
                        await Task.Delay(50, timeout.Token);
                        Require(forwarding.ActiveConnections > 0, "未能在原 UDP 关联过期前复用端口。");
                    }
                    var pairs = new[] { (v4, client4), (v6, client6) };
                    if (!direct)
                        Array.Reverse(pairs);
                    foreach (var (target, local) in pairs)
                    {
                        string path = direct ? "DIRECT" : "SOCKS5";
                        string family = target.Equals(v4) ? "IPv4" : "IPv6";
                        using var step = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
                        step.CancelAfter(TimeSpan.FromSeconds(12));
                        var token = step.Token;
                        // 最后一条直连和第一条代理使用相同 UDP 五元组，验证绑定变化会触发重新分流。
                        if (direct)
                            await VerifyTcpAsync();
                        var remote = new IPEndPoint(target, udpPort);
                        var exchange = ExchangeUdpAsync(local, remote, !direct && target.Equals(v6) ? previousPort : null, token);
                        await Task.WhenAll(exchange, ServeUdpAsync(udp, token),
                            direct ? Task.CompletedTask : ProxyUdpAsync(proxy, remote, token));
                        if (direct && target.Equals(v6))
                            previousPort = await exchange;
                        if (!direct && target.Equals(v6))
                        {
                            Require(previousPort == await exchange, "UDP 端口未复用。");
                            Console.WriteLine("同一 UDP 五元组重新绑定后按新规则进入 SOCKS5。");
                        }
                        Console.WriteLine($"{path} {family} UDP 三个数据报、边界和来源通过。");
                        if (!direct)
                            await VerifyTcpAsync();

                        async Task VerifyTcpAsync()
                        {
                            var endpoint = new IPEndPoint(target, tcpPort);
                            await Task.WhenAll(ExchangeTcpAsync(local, endpoint, token), ServeTcpAsync(tcp, token),
                                direct ? Task.CompletedTask : ProxyTcpAsync(proxy, endpoint, token));
                            Console.WriteLine($"{path} {family} TCP 双向大载荷和半关闭通过。");
                        }
                    }
                }
                await VerifyRejectAsync(v4, forwarding, timeout.Token);
                Require(forwarding.DirectConnections == 4 && forwarding.ProxiedConnections == 4 &&
                    forwarding.RejectedConnections >= 2 && forwarding.FailedConnections == 0 &&
                    peer.DirectConnections == 4 && peer.FailedConnections == 0, "出口计数或绕行路径与预期不符。");
                Console.WriteLine("白名单直连 4 条，重载后代理 4 条，REJECT 生效，上游网卡仅收到 4 条直连。");
            }
            catch
            {
                Report("TUN", forwarding);
                Report("上游", peer);
                throw;
            }
        }
        Require(session.Completion.IsCompletedSuccessfully && forwarding.ActiveConnections == 0 &&
            tunnel.IsSessionActive && !tunnel.HasNetworkChanges, "会话退出后仍有连接或接管配置。");
    }
    finally
    {
        timeout.Cancel();
        await serving;
    }
    upstream.RestoreNetwork();
    Require(peer.ActiveConnections == 0 && !upstream.HasNetworkChanges, "上游仍有活动连接或配置。");
    Console.WriteLine("转发停止，所有出口关闭，双栈接管和上游配置已恢复。");
}

static string Rules(int proxyPort, bool direct) => $$"""
    {
      "outbounds": [{"name":"LAB","type":"socks5","host":"127.0.0.1","port":{{proxyPort}}}],
      "directApps": [{"type":"PROCESS-PATH","value":{{JsonSerializer.Serialize(Environment.ProcessPath)}},
                      "enabled":{{(direct ? "true" : "false")}}}],
      "rules": [{"type":"DST-PORT","value":"1","outbound":"REJECT"},{"type":"MATCH","outbound":"LAB"}]
    }
    """;

static void Report(string name, TunForwarder f) =>
    Console.Error.WriteLine($"{name} active={f.ActiveConnections} direct={f.DirectConnections} " +
        $"proxy={f.ProxiedConnections} reject={f.RejectedConnections} dropped={f.DroppedPackets} " +
        $"failed={f.FailedConnections} {f.LastError?.GetType().Name} {f.LastError?.Message}");

static void Require(bool success, string message)
{
    if (!success)
        throw new InvalidDataException(message);
}

static async Task ExchangeTcpAsync(IPAddress local, IPEndPoint remote, CancellationToken token)
{
    using var socket = new Socket(remote.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
    await socket.ConnectAsync(remote, token);
    Require(((IPEndPoint)socket.LocalEndPoint!).Address.Equals(local), "TCP 未选择接管网卡。");
    using var stream = new NetworkStream(socket);
    byte[] data = RandomNumberGenerator.GetBytes(256 * 1024 + 37);
    await stream.WriteAsync(data, token);
    socket.Shutdown(SocketShutdown.Send);
    byte[] response = new byte[data.Length];
    await stream.ReadExactlyAsync(response, token);
    Array.Reverse(data);
    Require(response.AsSpan().SequenceEqual(data) && await stream.ReadAsync(new byte[1], token) == 0,
        "TCP 回包内容或 EOF 不符合预期。");
}

static async Task ServeTcpAsync(TcpListener listener, CancellationToken token)
{
    using var socket = await listener.AcceptSocketAsync(token);
    using var stream = new NetworkStream(socket);
    byte[] data = new byte[256 * 1024 + 37];
    await stream.ReadExactlyAsync(data, token);
    Require(await stream.ReadAsync(new byte[1], token) == 0, "TCP 上游未收到半关闭。");
    Array.Reverse(data);
    await stream.WriteAsync(data, token);
    socket.Shutdown(SocketShutdown.Send);
}

static async Task<int> ExchangeUdpAsync(IPAddress local, IPEndPoint remote, int? sourcePort, CancellationToken token)
{
    using var socket = new Socket(remote.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
    if (sourcePort.HasValue)
        socket.Bind(new IPEndPoint(local, sourcePort.Value));
    socket.Connect(remote);
    Require(((IPEndPoint)socket.LocalEndPoint!).Address.Equals(local), "UDP 未选择接管网卡。");
    foreach (int length in new[] { 17, 0, 1199 })
    {
        byte[] data = RandomNumberGenerator.GetBytes(length);
        await socket.SendAsync(data, SocketFlags.None, token);
        byte[] reply = new byte[1500];
        int count = await socket.ReceiveAsync(reply, SocketFlags.None, token);
        Array.Reverse(data);
        Require(reply.AsSpan(0, count).SequenceEqual(data), "UDP 回包内容或长度不符。");
    }
    return ((IPEndPoint)socket.LocalEndPoint!).Port;
}

static async Task ServeUdpAsync(UdpClient listener, CancellationToken token)
{
    IPEndPoint? source = null;
    for (int i = 0; i < 3; i++)
    {
        var request = await listener.ReceiveAsync(token);
        source ??= request.RemoteEndPoint;
        Require(source.Equals(request.RemoteEndPoint), "UDP 未复用关联。");
        Array.Reverse(request.Buffer);
        await listener.SendAsync(request.Buffer, source, token);
    }
}

static async Task VerifyRejectAsync(IPAddress target, TunForwarder forwarding, CancellationToken token)
{
    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
    timeout.CancelAfter(TimeSpan.FromSeconds(6));
    var remote = new IPEndPoint(target, 1);
    using var tcp = new Socket(remote.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
    try
    {
        await tcp.ConnectAsync(remote, timeout.Token);
        throw new InvalidDataException("REJECT 仍建立了 TCP 连接。");
    }
    catch (SocketException error) when (error.SocketErrorCode == SocketError.ConnectionRefused) { }
    long rejected = forwarding.RejectedConnections;
    using var udp = new Socket(remote.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
    udp.Connect(remote);
    await udp.SendAsync(new byte[] { 1 }, SocketFlags.None, timeout.Token);
    while (forwarding.RejectedConnections == rejected)
        await Task.Delay(20, timeout.Token);
}

// 仅监听回环并核对本次测试的目标。上游固定为本机响应服务，不接受任意转发目的地。
static async Task GreetAsync(NetworkStream control, byte[] request, int port, CancellationToken token)
{
    byte[] greeting = new byte[3];
    await control.ReadExactlyAsync(greeting, token);
    Require(greeting is [5, 1, 0], "SOCKS5 认证方法不符。");
    await control.WriteAsync(new byte[] { 5, 0 }, token);
    byte[] bytes = new byte[request.Length];
    await control.ReadExactlyAsync(bytes, token);
    Require(bytes.AsSpan().SequenceEqual(request), "SOCKS5 命令或目的地址不符。");
    byte[] response = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
    BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(8), (ushort)port);
    await control.WriteAsync(response, token);
}

static byte[] Header(IPEndPoint target, bool tcp)
{
    byte[] address = target.Address.GetAddressBytes();
    return [(byte)(tcp ? 5 : 0), (byte)(tcp ? 1 : 0), 0, (byte)(address.Length == 4 ? 1 : 4),
        .. address, (byte)(target.Port >> 8), (byte)target.Port];
}

static async Task ProxyTcpAsync(TcpListener proxy, IPEndPoint remote, CancellationToken token)
{
    using var client = await proxy.AcceptSocketAsync(token);
    using var control = new NetworkStream(client);
    using var peer = new TcpClient();
    await peer.ConnectAsync(IPAddress.Loopback, remote.Port, token);
    await GreetAsync(control, Header(remote, tcp: true), remote.Port, token);
    using var target = peer.GetStream();
    await control.CopyToAsync(target, token);
    peer.Client.Shutdown(SocketShutdown.Send);
    await target.CopyToAsync(control, token);
    client.Shutdown(SocketShutdown.Send);
}

static async Task ProxyUdpAsync(TcpListener proxy, IPEndPoint remote, CancellationToken token)
{
    using var socket = await proxy.AcceptSocketAsync(token);
    using var control = new NetworkStream(socket);
    using var relay = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
    using var peer = new UdpClient();
    peer.Connect(IPAddress.Loopback, remote.Port);
    await GreetAsync(control, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0], ((IPEndPoint)relay.Client.LocalEndPoint!).Port, token);
    byte[] header = Header(remote, tcp: false);
    for (int i = 0; i < 3; i++)
    {
        var packet = await relay.ReceiveAsync(token);
        Require(packet.Buffer.AsSpan().StartsWith(header), "SOCKS5 UDP 头与目标不符。");
        await peer.SendAsync(packet.Buffer.AsMemory(header.Length), token);
        var reply = await peer.ReceiveAsync(token);
        byte[] framed = [.. header, .. reply.Buffer];
        await relay.SendAsync(framed, packet.RemoteEndPoint, token);
    }
    Require(await control.ReadAsync(new byte[1], token) == 0, "UDP 空闲后控制连接未正常关闭。");
}

sealed class TestDestination : IOutboundConnector
{
    private readonly OutboundConnector _local = new();

    public ValueTask<Socket> ConnectTcpAsync(Outbound outbound, IPEndPoint target, CancellationToken token) =>
        _local.ConnectTcpAsync(outbound, new IPEndPoint(IPAddress.Loopback, target.Port), token);

    public ValueTask<IUdpAssociation> OpenUdpAsync(Outbound outbound, IPEndPoint target, CancellationToken token) =>
        _local.OpenUdpAsync(outbound, new IPEndPoint(IPAddress.Loopback, target.Port), token);
}
