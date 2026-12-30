#:property TargetFramework=net10.0-windows
#:property PublishAot=false
#:project ../src/TunPilot.Service/TunPilot.Service.csproj

using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using TunPilot.Network;
using TunPilot.Routing;
using TunPilot.Service;

using var identity = WindowsIdentity.GetCurrent();
if (args is not ["--verify-public", var host, var portText] ||
    !IPAddress.TryParse(host, out var proxy) || !ushort.TryParse(portText, out var port) || port == 0 ||
    !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
{
    Console.Error.WriteLine("仅在测试虚拟机管理员终端运行 InspectPublicForwarding.exe --verify-public <SOCKS5 IP> <端口>。");
    return 2;
}

var https = new IPEndPoint(IPAddress.Parse("1.1.1.1"), 443);
var stun = new IPEndPoint(IPAddress.Parse("162.159.207.0"), 3478);
var local = IPAddress.Parse("192.0.2.1");
string stage = "接管前";
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(100));
try
{
    var original = await CheckAsync(null, null, false);
    stage = "启动接管";
    using (var adapter = WintunAdapter.Create($"TunPilot-Verify-Public-{Guid.NewGuid():N}"))
    {
        adapter.StartSession();
        var config = new TunNetworkConfiguration
        {
            Addresses = [new(local, 30)],
            Routes = [new(https.Address, 32), new(stun.Address, 32)]
        };
        var engine = RoutingEngine.FromJson(Rules(true));
        var session = await WindowsForwardingSession.StartAsync(adapter, config, engine, cancellationToken: timeout.Token);
        var forwarder = session.Forwarder;
        await using (session)
        {
            try
            {
                stage = "DIRECT";
                await CheckAsync((local, local), forwarder, false);
                engine.ReloadJson(Rules(false));
                stage = "SOCKS5";
                await CheckAsync((local, local), forwarder, true);
            }
            finally
            {
                Console.WriteLine($"DIRECT={forwarder.DirectConnections} SOCKS5={forwarder.ProxiedConnections} " +
                    $"REJECT={forwarder.RejectedConnections} failed={forwarder.FailedConnections} " +
                    $"dropped={forwarder.DroppedPackets} {forwarder.LastError?.Message}");
            }
        }
        stage = "停止接管";
        Require(session.Completion.IsCompletedSuccessfully && !adapter.HasNetworkChanges &&
            forwarder.ActiveConnections == 0 && forwarder.FailedConnections == 0, "存在异常连接或接管配置残留。");
    }
    stage = "恢复后";
    await CheckAsync(original, null, false);
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine($"{stage}，{error.GetType().Name}，{error.Message}");
    return 1;
}

string Rules(bool direct) => JsonSerializer.Serialize(new
{
    directApps = new[] { new { type = "PROCESS-PATH", value = Environment.ProcessPath, enabled = direct } },
    outbounds = new[] { new { name = "LAB", type = "socks5", host = proxy.ToString(), port } },
    // 即使有其他应用同时访问测试地址，也不把它的连接交给测试代理。
    rules = new object[]
    {
        new { type = "PROCESS-PATH", value = Environment.ProcessPath, outbound = "LAB" },
        new { type = "IP-CIDR", value = "0.0.0.0/0", outbound = "REJECT" },
        new { type = "MATCH", outbound = "LAB" }
    }
});

async Task<(IPAddress Tcp, IPAddress Udp)> CheckAsync((IPAddress Tcp, IPAddress Udp)? expected,
    TunForwarder? forwarder, bool proxied)
{
    long direct = forwarder?.DirectConnections ?? 0;
    long socks = forwarder?.ProxiedConnections ?? 0;
    void CheckRoute(int count)
    {
        if (forwarder is null)
            return;
        Require(forwarder.DirectConnections == direct + (proxied ? 0 : count) &&
            forwarder.ProxiedConnections == socks + (proxied ? count : 0) &&
            forwarder.FailedConnections == 0 && forwarder.RejectedConnections == 0, "出口计数不符。");
    }

    using var step = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
    step.CancelAfter(TimeSpan.FromSeconds(23));
    var timer = Stopwatch.StartNew();
    Console.WriteLine($"{stage} TCP 开始");
    IPAddress tcpSource = await HttpsAsync(step.Token);
    Require(expected is null || tcpSource.Equals(expected.Value.Tcp), "TCP 源地址不符。");
    CheckRoute(1);
    Console.WriteLine($"{stage} TCP TLS 证书、HTTP 200 和 DNS 答案通过，{timer.ElapsedMilliseconds} ms");

    timer.Restart();
    using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    udp.Connect(stun);
    var udpSource = ((IPEndPoint)udp.LocalEndPoint!).Address;
    Require(expected is null || udpSource.Equals(expected.Value.Udp), "UDP 源地址不符。");
    for (int i = 0; i < 2; i++)
        await StunAsync(udp, step.Token);
    CheckRoute(2);
    Console.WriteLine($"{stage} UDP 两次 STUN 事务通过，{timer.ElapsedMilliseconds} ms");
    return (tcpSource, udpSource);
}

async Task<IPAddress> HttpsAsync(CancellationToken token)
{
    // 直接连接指定 IP，保留域名用于 SNI 和证书校验。每轮新建连接，禁用系统代理和重定向。
    using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
    using var handler = new SocketsHttpHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        ConnectCallback = async (_, ct) =>
        {
            await socket.ConnectAsync(https, ct);
            return new NetworkStream(socket);
        }
    };
    using var client = new HttpClient(handler) { MaxResponseContentBufferSize = 65536 };
    client.DefaultRequestHeaders.Accept.ParseAdd("application/dns-json");
    using var response = await client.GetAsync("https://cloudflare-dns.com/dns-query?name=stun.cloudflare.com&type=A", token);
    Require(response.StatusCode == HttpStatusCode.OK, $"HTTPS 返回 {(int)response.StatusCode}。");
    using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(token));
    var root = json.RootElement;
    Require(root.GetProperty("Status").GetInt32() == 0 && root.GetProperty("Answer").EnumerateArray().Any(a =>
        a.GetProperty("name").GetString()?.TrimEnd('.') == "stun.cloudflare.com" &&
        a.GetProperty("type").GetInt32() == 1 && a.GetProperty("data").GetString() == stun.Address.ToString()),
        "HTTPS 返回的 STUN 地址与测试目标不符。");
    return ((IPEndPoint)socket.LocalEndPoint!).Address;
}

static async Task StunAsync(Socket socket, CancellationToken token)
{
    byte[] request = new byte[20];
    request[1] = 1; // Binding Request
    BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(4), 0x2112A442);
    RandomNumberGenerator.Fill(request.AsSpan(8));
    await socket.SendAsync(request, SocketFlags.None, token);
    byte[] reply = new byte[2048];
    int size = await socket.ReceiveAsync(reply, SocketFlags.None, token);
    Require(size >= 20 && reply[0] == 1 && reply[1] == 1 &&
        BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(2)) == size - 20 &&
        reply.AsSpan(4, 16).SequenceEqual(request.AsSpan(4)), "STUN 响应头或事务 ID 不符。");

    // 按四字节对齐遍历属性。只核对 XOR-MAPPED-ADDRESS 的结构，不打印公网地址。
    bool mapped = false;
    for (int pos = 20; pos < size;)
    {
        Require(pos + 4 <= size, "STUN 属性头截断。");
        int type = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(pos));
        int length = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(pos + 2));
        pos += 4;
        int padded = (length + 3) & ~3;
        Require(pos + padded <= size, "STUN 属性截断。");
        if (type == 0x0020 && length == 8 && reply[pos + 1] == 1 &&
            BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(pos + 2)) != 0x2112)
            mapped = true;
        pos += padded;
    }
    Require(mapped, "STUN 缺少 IPv4 映射地址。");
}

static void Require(bool ok, string message)
{
    if (!ok)
        throw new InvalidDataException(message);
}
