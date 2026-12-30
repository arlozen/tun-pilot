#:property TargetFramework=net10.0-windows
#:property PublishAot=false
#:project ../src/TunPilot.Network/TunPilot.Network.csproj

using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Principal;
using TunPilot.Network;

bool verifyPackets = args is ["--verify-packets"];
bool verifyTakeover = args is ["--verify-takeover"];
if (!verifyPackets && !verifyTakeover && args is not ["--verify"])
{
    Console.Error.WriteLine("仅在测试虚拟机中以管理员身份运行 InspectWintun.exe --verify、--verify-packets 或 --verify-takeover。");
    Console.Error.WriteLine("首次创建网卡会安装驱动。--verify-takeover 会短暂接管双栈默认流量并中断其他连接。");
    return 2;
}

using var identity = WindowsIdentity.GetCurrent();
if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
{
    Console.Error.WriteLine("验证 Wintun 需要管理员权限。");
    return 2;
}

// 仅操作本次运行随机命名的网卡。复用同一名称验证上轮已清理。
string name = $"TunPilot-Verify-{Guid.NewGuid():N}";
try
{
    for (int round = 1; round <= 2; round++)
    {
        using (var owner = WintunAdapter.Create(name))
        {
            WaitForInterface(network => network is not null, "创建");
            using (var opened = WintunAdapter.Open(name))
            {
                if (!owner.IsOwner || opened.IsOwner || owner.Luid == 0 || owner.Luid != opened.Luid)
                    throw new InvalidOperationException("打开的网卡与创建的网卡不符。");
            }
            Console.WriteLine($"[{round}] 创建并按名打开成功，LUID 一致，已释放打开句柄。");

            owner.StartSession();
            WaitForInterface(network => network?.OperationalStatus == OperationalStatus.Up, "启动会话");
            owner.StopSession();
            WaitForInterface(network => network is { OperationalStatus: not OperationalStatus.Up }, "停止会话");
            owner.StartSession(128 * 1024);
            WaitForInterface(network => network?.OperationalStatus == OperationalStatus.Up, "重启会话");
            Console.WriteLine($"[{round}] Windows 确认会话启停和重启成功。");

            if (verifyTakeover)
                VerifyTakeover(owner, defaults: round == 2);
            else if (verifyPackets)
            {
                owner.ConfigureNetwork(TestConfiguration());
                VerifyTraffic(owner, IPAddress.Parse("192.0.2.1"), IPAddress.Parse("192.0.2.2"));
                VerifyTraffic(owner, IPAddress.Parse("2001:db8:5::1"), IPAddress.Parse("2001:db8:5::2"));
                VerifyCancellation(owner);
            }
        }

        WaitForInterface(network => network is null, "移除");
        try
        {
            using var stale = WintunAdapter.Open(name);
            throw new InvalidOperationException("释放后仍可打开原网卡。");
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 1168) // ERROR_NOT_FOUND
        {
            Console.WriteLine($"[{round}] 已释放活动会话和网卡，再次打开返回 ERROR_NOT_FOUND。");
        }
    }
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine($"{error.GetType().Name}，{error.Message}");
    return 1;
}

void WaitForInterface(Func<NetworkInterface?, bool> matches, string operation)
{
    var elapsed = Stopwatch.StartNew();
    while (elapsed.Elapsed < TimeSpan.FromSeconds(10))
    {
        var network = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n => n.Name == name);
        if (matches(network))
            return;
        Thread.Sleep(100);
    }
    throw new TimeoutException($"Windows 未在 10 秒内确认网卡状态变更（{operation}）。");
}

static TunNetworkConfiguration TestConfiguration(IPNetwork[]? routes = null, IPNetwork[]? bypass = null) => new()
{
    Addresses = [new(IPAddress.Parse("192.0.2.1"), 30), new(IPAddress.Parse("2001:db8:5::1"), 126)],
    Routes = routes ?? [],
    ExcludedRoutes = bypass ?? [],
    RouteMetric = 7
};

static void VerifyTakeover(WintunAdapter owner, bool defaults)
{
    var configuration = TestConfiguration(defaults
        ? [IPNetwork.Parse("0.0.0.0/0"), IPNetwork.Parse("::/0")]
        : [IPNetwork.Parse("198.51.100.0/24"), IPNetwork.Parse("2001:db8:6::/120")],
        [IPNetwork.Parse("198.51.100.3/32"), IPNetwork.Parse("2001:db8:6::3/128")]);
    IPAddress[] peers = [IPAddress.Parse("198.51.100.2"), IPAddress.Parse("2001:db8:6::2")];
    IPAddress[] outside = [IPAddress.Parse("100.64.0.9"), IPAddress.Parse("fd00:6::9")];
    var bypass = configuration.ExcludedRoutes.Select(prefix => prefix.BaseAddress).ToArray();
    var before = peers.Concat(outside).Concat(bypass).ToDictionary(ip => ip, SourceFor);

    owner.ConfigureNetwork(configuration);
    try
    {
        for (int i = 0; i < peers.Length; i++)
        {
            var local = configuration.Addresses[i].Address;
            CheckSource(bypass[i], before[bypass[i]]);
            CheckSource(outside[i], defaults ? local : before[outside[i]]);
            VerifyTraffic(owner, local, peers[i]);
        }
        Console.WriteLine($"{(defaults ? "双栈默认流量" : "指定双栈网段")}接管成功，绕行地址保持原选路。");
    }
    finally
    {
        if (defaults)
            owner.StopSession();
        else
            owner.RestoreNetwork();
    }

    if (owner.HasNetworkChanges || owner.IsSessionActive == defaults)
        throw new InvalidOperationException("恢复后会话或网络配置状态不符。");
    foreach (var (peer, source) in before)
        CheckSource(peer, source);
    var addresses = NetworkInterface.GetAllNetworkInterfaces().Single(n => n.Name == owner.Name)
        .GetIPProperties().UnicastAddresses;
    if (configuration.Addresses.Any(local => addresses.Any(item => item.Address.Equals(local.Address))))
        throw new InvalidOperationException("恢复后仍有测试地址。");
    Console.WriteLine($"{(defaults ? "停止会话" : "显式恢复")}后测试地址已移除，选路与接管前一致。");
}

// 用未绑定的 UDP 套接字查询 Windows 选择的源地址，不向绕行或网段外的地址发包。
static IPAddress? SourceFor(IPAddress peer)
{
    using var udp = new Socket(peer.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
    try
    {
        udp.Connect(peer, 45678);
        return ((IPEndPoint)udp.LocalEndPoint!).Address;
    }
    catch (SocketException error) when (error.SocketErrorCode is SocketError.NetworkUnreachable
        or SocketError.HostUnreachable or SocketError.AddressNotAvailable)
    {
        return null;
    }
}

static void CheckSource(IPAddress peer, IPAddress? expected)
{
    if (!Equals(SourceFor(peer), expected))
        throw new InvalidOperationException($"到 {peer} 的选路与预期不符。");
}

static void VerifyTraffic(WintunAdapter adapter, IPAddress localAddress, IPAddress peerAddress)
{
    var peer = new IPEndPoint(peerAddress, 45678);
    using var udp = new Socket(localAddress.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
    udp.Connect(peer);
    if (!((IPEndPoint)udp.LocalEndPoint!).Address.Equals(localAddress))
        throw new InvalidOperationException($"到 {peerAddress} 的 UDP 流量未选择临时网卡。");
    byte[] challenge = Guid.NewGuid().ToByteArray();
    udp.Send(challenge);
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    var packet = ReadOutbound(adapter, udp, localAddress, peer, timeout.Token);
    if (!packet.Payload.SequenceEqual(challenge))
        throw new InvalidDataException("UDP 负载与预期不符。");

    // 交换等长、按 16 位对齐的地址和端口，IP 与 UDP 校验和保持不变。
    byte[] reply = ReverseAddresses(packet);
    int port = packet.HeaderLength;
    (reply[port], reply[port + 2]) = (reply[port + 2], reply[port]);
    (reply[port + 1], reply[port + 3]) = (reply[port + 3], reply[port + 1]);
    adapter.SendPacket(reply);
    udp.ReceiveTimeout = 5000;
    byte[] received = new byte[challenge.Length + 1];
    int count = udp.Receive(received);
    if (!received.AsSpan(0, count).SequenceEqual(challenge))
        throw new InvalidDataException("UDP 套接字收到的回包不符。");
    Console.WriteLine($"IPv{packet.Version} UDP 五元组、载荷和套接字回包验证通过。");

    using var tcp = new Socket(localAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
    using var connectTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    var connecting = tcp.ConnectAsync(peer, connectTimeout.Token).AsTask();
    try
    {
        var syn = ReadOutbound(adapter, tcp, localAddress, peer, connectTimeout.Token);
        if ((syn.Bytes[syn.HeaderLength + 13] & 0x12) != 0x02)
            throw new InvalidDataException("未捕获预期的 TCP SYN。");
        Console.WriteLine($"IPv{syn.Version} TCP SYN 和五元组验证通过。");
    }
    finally
    {
        connectTimeout.Cancel();
        try { connecting.GetAwaiter().GetResult(); }
        catch (OperationCanceledException) { }
    }

    VerifyPing(adapter, localAddress, peerAddress);
}

static byte[] ReverseAddresses(IpPacket packet)
{
    if (packet.HeaderLength != (packet.Version == 4 ? 20 : 40))
        throw new InvalidDataException("验证程序仅对无选项、无扩展头的测试包回包。");
    byte[] reply = packet.Bytes.ToArray();
    int addressSize = packet.Version == 4 ? 4 : 16;
    int offset = packet.HeaderLength - 2 * addressSize;
    packet.DestinationAddress.TryWriteBytes(reply.AsSpan(offset), out _);
    packet.SourceAddress.TryWriteBytes(reply.AsSpan(offset + addressSize), out _);
    return reply;
}

static void VerifyPing(WintunAdapter adapter, IPAddress local, IPAddress peer)
{
    bool v4 = local.AddressFamily == AddressFamily.InterNetwork;
    byte[] challenge = Guid.NewGuid().ToByteArray();
    using var ping = new Ping();
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    var pending = ping.SendPingAsync(peer, 5000, challenge);
    while (true)
    {
        if (!IpPacket.TryParse(adapter.ReceivePacket(timeout.Token), out var request)
            || request.Protocol != (v4 ? ProtocolType.Icmp : ProtocolType.IcmpV6)
            || request.IcmpType != (v4 ? 8 : 128) || request.IcmpCode != 0
            || !request.SourceAddress.Equals(local) || !request.DestinationAddress.Equals(peer)
            || !request.Payload.SequenceEqual(challenge))
            continue;

        byte[] reply = ReverseAddresses(request);
        var message = reply.AsSpan(request.HeaderLength);
        // 交换地址不改变伪首部的和。只有 ICMP 类型改变，按反码加法更新校验和。
        byte replyType = v4 ? (byte)0 : (byte)129;
        int checksum = BinaryPrimitives.ReadUInt16BigEndian(message[2..]);
        int adjusted = checksum + ((message[0] - replyType) << 8);
        BinaryPrimitives.WriteUInt16BigEndian(message[2..], (ushort)((adjusted + 65535) % 65535));
        message[0] = replyType;
        adapter.SendPacket(reply);
        break;
    }
    var result = pending.GetAwaiter().GetResult();
    if (result.Status != IPStatus.Success || !result.Address.Equals(peer) || !result.Buffer.AsSpan().SequenceEqual(challenge))
        throw new InvalidDataException($"Ping 回包不符，状态为 {result.Status}。");
    Console.WriteLine($"{(v4 ? "ICMP" : "ICMPv6")} Echo 请求和 Ping 回包验证通过。");
}

static IpPacket ReadOutbound(WintunAdapter adapter, Socket socket, IPAddress localAddress, IPEndPoint peer,
    CancellationToken token)
{
    // TCP 握手完成前 LocalEndPoint 可能仍为通配地址。取实际分配的端口，按预期网卡地址核对包头。
    var local = (IPEndPoint)socket.LocalEndPoint!;
    var expected = new ConnectionKey(socket.ProtocolType, localAddress, local.Port,
        peer.Address, peer.Port, DateTimeOffset.UtcNow);
    while (true)
    {
        byte[] bytes = adapter.ReceivePacket(token);
        if (IpPacket.TryParse(bytes, out var packet) && packet.GetOutboundConnection(expected.ObservedAt) == expected)
            return packet;
    }
}

static void VerifyCancellation(WintunAdapter adapter)
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(250));
    try
    {
        while (true)
            adapter.ReceivePacket(timeout.Token);
    }
    catch (OperationCanceledException) when (timeout.IsCancellationRequested)
    {
        Console.WriteLine("读取已按要求取消。");
    }
}
