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
using TunPilot.Core;
using TunPilot.Dns;
using TunPilot.Network;
using TunPilot.Proxy;
using TunPilot.Routing;
using TunPilot.Service;

using var identity = WindowsIdentity.GetCurrent();
if (args is not ["--verify-public" or "--verify-domains" or "--verify-sniffing", var host, var portText] ||
    !IPAddress.TryParse(host, out var proxy) || !ushort.TryParse(portText, out var port) || port == 0 ||
    !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
{
    Console.Error.WriteLine("仅在测试虚拟机管理员终端运行 InspectPublicForwarding.exe --verify-public、--verify-domains 或 --verify-sniffing，后接 SOCKS5 IP 和端口。");
    return 2;
}

bool domains = args[0] == "--verify-domains";
bool sniffing = args[0] == "--verify-sniffing";
var dnsServer = new IPEndPoint(IPAddress.Parse("198.51.100.53"), 53);
var https = new IPEndPoint(IPAddress.Parse("1.1.1.1"), 443);
var stun = new IPEndPoint(IPAddress.Parse("162.159.207.0"), 3478);
var local = IPAddress.Parse("192.0.2.1");
string stage = "接管前";
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(100));
try
{
    if (sniffing)
    {
        await VerifySniffingAsync();
        return 0;
    }
    var original = await CheckAsync(null, null, false);
    if (domains)
        await VerifyDomainsAsync();
    else
        await VerifySessionAsync(null);
    stage = "恢复后";
    await CheckAsync(original, null, false);
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine($"{stage}，{error.GetType().Name}，{error.Message}");
    return 1;
}

async Task VerifySniffingAsync()
{
    var originalTls = await WebAsync(true, timeout.Token);
    var originalHttp = await WebAsync(false, timeout.Token);
    Console.WriteLine("接管前 HTTPS 证书、DNS 答案和明文 HTTP 重定向通过。");
    stage = "启动嗅探接管";
    using (var adapter = WintunAdapter.Create($"TunPilot-Verify-Sniff-{Guid.NewGuid():N}"))
    {
        adapter.StartSession();
        var config = new TunNetworkConfiguration { Addresses = [new(local, 30)], Routes = [new(https.Address, 32)] };
        var engine = RoutingEngine.FromJson(Rules(true, rejectDomains: true));
        var session = await WindowsForwardingSession.StartAsync(adapter, config, engine,
            cancellationToken: timeout.Token, trustedDnsServers: []);
        var forwarder = session.Forwarder;
        await using (session)
        {
            try
            {
                await CheckPairAsync(direct: true);
                engine.ReloadJson(Rules(false));
                await CheckPairAsync(direct: false);
                await CheckDeniedAsync(tls: false, literalHost: true);
                engine.ReloadJson(Rules(false, rejectDomains: true));
                await CheckDeniedAsync(tls: true);
                await CheckDeniedAsync(tls: false);
            }
            finally
            {
                Console.WriteLine($"DIRECT={forwarder.DirectConnections} SOCKS5={forwarder.ProxiedConnections} " +
                    $"REJECT={forwarder.RejectedConnections} SNI={forwarder.TlsSniConnections} " +
                    $"Host={forwarder.HttpHostConnections} fallback={forwarder.SniffFallbacks} " +
                    $"failed={forwarder.FailedConnections} dropped={forwarder.DroppedPackets} {forwarder.LastError?.Message}");
            }
        }
        stage = "停止嗅探接管";
        Require(session.Completion.IsCompletedSuccessfully && !adapter.HasNetworkChanges &&
            forwarder.ActiveConnections == 0 && forwarder.FailedConnections == 0, "存在异常连接或接管配置残留。");

        async Task CheckPairAsync(bool direct)
        {
            foreach (bool tls in new[] { true, false })
            {
                stage = (direct ? "白名单 DIRECT " : "域名 SOCKS5 ") + (tls ? "TLS SNI" : "HTTP Host");
                long opened = forwarder.DirectConnections, proxied = forwarder.ProxiedConnections;
                Require((await WebAsync(tls, timeout.Token)).Equals(local), "未使用接管网卡。");
                Require(forwarder.DirectConnections == opened + (direct ? 1 : 0) &&
                    forwarder.ProxiedConnections == proxied + (direct ? 0 : 1) &&
                    forwarder.RejectedConnections == 0 && forwarder.FailedConnections == 0, "出口计数不符。");
                Require(forwarder.TlsSniConnections == (direct ? 0 : 1) &&
                    forwarder.HttpHostConnections == (direct || tls ? 0 : 1) &&
                    forwarder.SniffFallbacks == 0 && session.Dns.Lookup(https.Address) is null, "嗅探来源或缓存不符。");
                Console.WriteLine($"{stage}，公网应答、源地址和出口计数通过。");
            }
        }

        async Task CheckDeniedAsync(bool tls, bool literalHost = false)
        {
            stage = literalHost ? "IP 字面量回退" : tls ? "TLS SNI 拒绝" : "HTTP Host 拒绝";
            long rejected = forwarder.RejectedConnections;
            long sni = forwarder.TlsSniConnections, http = forwarder.HttpHostConnections;
            long fallback = forwarder.SniffFallbacks;
            try
            {
                await WebAsync(tls, timeout.Token, literalHost);
                throw new InvalidDataException("拒绝规则仍收到公网应答。");
            }
            catch (HttpRequestException error) when (error.GetBaseException() is
                SocketException { SocketErrorCode: SocketError.ConnectionReset }) { }
            long count = forwarder.RejectedConnections - rejected;
            Require(count > 0 && forwarder.DirectConnections == 2 && forwarder.ProxiedConnections == 2 &&
                forwarder.FailedConnections == 0 && forwarder.TlsSniConnections == sni + (tls ? count : 0) &&
                forwarder.HttpHostConnections == http + (!tls && !literalHost ? count : 0) &&
                forwarder.SniffFallbacks == fallback + (literalHost ? count : 0) &&
                session.Dns.Lookup(https.Address) is null, "拒绝来源或出口计数不符。");
            Console.WriteLine($"{stage}，连接已复位，未打开出口。");
        }
    }
    stage = "恢复后";
    Require((await WebAsync(true, timeout.Token)).Equals(originalTls) &&
        (await WebAsync(false, timeout.Token)).Equals(originalHttp), "原路径未恢复。");
    Console.WriteLine("恢复后 HTTPS 和 HTTP 原路径及公网响应通过。");
}

async Task VerifySessionAsync(Func<DnsAssociationCache, Task>? resolve)
{
    stage = "启动接管";
    using (var adapter = WintunAdapter.Create($"TunPilot-Verify-Public-{Guid.NewGuid():N}"))
    {
        adapter.StartSession();
        var config = new TunNetworkConfiguration
        {
            Addresses = [new(local, 30)],
            Routes = domains ? [new(https.Address, 32), new(stun.Address, 32), new(dnsServer.Address, 32)]
                : [new(https.Address, 32), new(stun.Address, 32)]
        };
        var engine = RoutingEngine.FromJson(Rules(!domains));
        // --verify-domains 单独验证 DNS 关联，不能让 ClientHello 提供名称。
        var session = await WindowsForwardingSession.StartAsync(adapter, config, engine,
            new ForwardingOptions { EnableDomainSniffing = !domains }, timeout.Token, [dnsServer.Address]);
        var forwarder = session.Forwarder;
        await using (session)
        {
            try
            {
                if (resolve is not null)
                {
                    stage = "未解析时 IP-CIDR 拒绝";
                    await CheckRejectAsync(forwarder);
                    engine.ReloadJson(Rules(true));
                    stage = "公网 DNS";
                    await resolve(session.Dns);
                    Require(forwarder.DirectConnections == 3, "三条 DNS 查询没有走接管网卡。");
                }
                stage = "DIRECT";
                await CheckAsync((local, local), forwarder, false);
                engine.ReloadJson(Rules(false));
                stage = domains ? "DOMAIN 和 DOMAIN-SUFFIX → SOCKS5" : "SOCKS5";
                await CheckAsync((local, local), forwarder, true);
                if (domains)
                {
                    engine.ReloadJson(Rules(false, rejectDomains: true));
                    stage = "域名规则重载后拒绝";
                    await CheckRejectAsync(forwarder);
                }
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
}

string Rules(bool direct, bool rejectDomains = false)
{
    var rules = new List<object>();
    if (domains || sniffing)
    {
        string outbound = rejectDomains ? "REJECT" : "LAB";
        rules.Add(new { type = "DOMAIN", value = sniffing ? "cloudflare-dns.com" : "one.one.one.one", outbound });
        rules.Add(new { type = "DOMAIN-SUFFIX", value = sniffing ? "one.one.one" : "cloudflare.com", outbound });
    }
    // 对照组使用相反的进程或 IP 规则，缺少域名时不能误通过。
    if (!sniffing && (!domains || rejectDomains))
        rules.Add(new { type = "PROCESS-PATH", value = Environment.ProcessPath, outbound = "LAB" });
    rules.Add(new { type = "IP-CIDR", value = "0.0.0.0/0", outbound = sniffing && rejectDomains ? "LAB" : "REJECT" });
    rules.Add(new { type = "MATCH", outbound = "LAB" });
    return JsonSerializer.Serialize(new
    {
        directApps = new[] { new { type = "PROCESS-PATH", value = Environment.ProcessPath, enabled = direct } },
        outbounds = new[] { new { name = "LAB", type = "socks5", host = proxy.ToString(), port } },
        rules
    });
}

async Task CheckRejectAsync(TunForwarder forwarder)
{
    using var step = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
    step.CancelAfter(TimeSpan.FromSeconds(8));
    long direct = forwarder.DirectConnections, socks = forwarder.ProxiedConnections;
    long rejected = forwarder.RejectedConnections;
    using var tcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
    try
    {
        await tcp.ConnectAsync(https, step.Token);
        throw new InvalidDataException("TCP 仍可连接。");
    }
    catch (SocketException error) when (error.SocketErrorCode == SocketError.ConnectionRefused) { }
    Require(forwarder.RejectedConnections > rejected, "TCP 拒绝计数未增加。");
    rejected = forwarder.RejectedConnections;
    using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    udp.Connect(stun);
    await udp.SendAsync(StunRequest(), SocketFlags.None, step.Token);
    while (forwarder.RejectedConnections == rejected)
        await Task.Delay(10, step.Token);
    Require(forwarder.DirectConnections == direct && forwarder.ProxiedConnections == socks &&
        forwarder.FailedConnections == 0, "拒绝时意外打开了出口或发生错误。");
    Console.WriteLine($"{stage}，TCP 和 UDP 均未打开出口。");
}

async Task<(IPAddress Tcp, IPAddress Udp)> CheckAsync((IPAddress Tcp, IPAddress Udp)? expected,
    TunForwarder? forwarder, bool proxied)
{
    long direct = forwarder?.DirectConnections ?? 0;
    long socks = forwarder?.ProxiedConnections ?? 0;
    long rejected = forwarder?.RejectedConnections ?? 0;
    void CheckRoute(int count)
    {
        if (forwarder is null)
            return;
        Require(forwarder.DirectConnections == direct + (proxied ? 0 : count) &&
            forwarder.ProxiedConnections == socks + (proxied ? count : 0) &&
            forwarder.FailedConnections == 0 && forwarder.RejectedConnections == rejected, "出口计数不符。");
    }

    using var step = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
    step.CancelAfter(TimeSpan.FromSeconds(23));
    var timer = Stopwatch.StartNew();
    Console.WriteLine($"{stage} TCP 开始");
    IPAddress tcpSource = await WebAsync(true, step.Token);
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

async Task<IPAddress> WebAsync(bool tls, CancellationToken token, bool literalHost = false)
{
    // 直接连接指定 IP，保留域名用于 SNI 和证书校验。每轮新建连接，禁用系统代理和重定向。
    using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
    using var handler = new SocketsHttpHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        ConnectCallback = async (_, ct) =>
        {
            await socket.ConnectAsync(tls ? https : new IPEndPoint(https.Address, 80), ct);
            return new NetworkStream(socket);
        }
    };
    using var client = new HttpClient(handler) { MaxResponseContentBufferSize = 65536 };
    if (!tls)
    {
        if (literalHost)
            client.DefaultRequestHeaders.Host = https.Address.ToString();
        using var redirect = await client.GetAsync("http://one.one.one.one/cdn-cgi/trace", token);
        Require(redirect.StatusCode == HttpStatusCode.MovedPermanently &&
            redirect.Headers.Location == new Uri("https://one.one.one.one/cdn-cgi/trace"), "HTTP 重定向目标不符。");
        return ((IPEndPoint)socket.LocalEndPoint!).Address;
    }
    client.DefaultRequestHeaders.Accept.ParseAdd("application/dns-json");
    string name = domains ? "one.one.one.one" : "cloudflare-dns.com";
    using var response = await client.GetAsync($"https://{name}/dns-query?name=stun.cloudflare.com&type=A", token);
    Require(response.StatusCode == HttpStatusCode.OK, $"HTTPS 返回 {(int)response.StatusCode}。");
    using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(token));
    var root = json.RootElement;
    Require(root.GetProperty("Status").GetInt32() == 0 && root.GetProperty("Answer").EnumerateArray().Any(a =>
        a.GetProperty("name").GetString()?.TrimEnd('.') == "stun.cloudflare.com" &&
        a.GetProperty("type").GetInt32() == 1 && a.GetProperty("data").GetString() == stun.Address.ToString()),
        "HTTPS 返回的 STUN 地址与测试目标不符。");
    return ((IPEndPoint)socket.LocalEndPoint!).Address;
}

static byte[] StunRequest()
{
    byte[] request = new byte[20];
    request[1] = 1; // Binding Request
    BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(4), 0x2112A442);
    RandomNumberGenerator.Fill(request.AsSpan(8));
    return request;
}

static async Task StunAsync(Socket socket, CancellationToken token)
{
    byte[] request = StunRequest();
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

async Task VerifyDomainsAsync()
{
    // 上游网卡只把测试服务器的 53 端口交给回环转发端。应用发出的原始 DNS 消息经 HTTPS 查询公网。
    stage = "启动 DNS 测试网卡";
    using var stop = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
    using var tcp = new TcpListener(IPAddress.Loopback, 0);
    tcp.Start();
    using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
    using var upstream = WintunAdapter.Create($"TunPilot-Verify-Dns-{Guid.NewGuid():N}");
    upstream.StartSession();
    upstream.ConfigureNetwork(new TunNetworkConfiguration
    {
        Addresses = [new(IPAddress.Parse("198.51.100.1"), 24)]
    }, stop.Token);
    var peer = new TunForwarder((key, _) => ValueTask.FromResult(
        key.RemoteAddress.Equals(dnsServer.Address) && key.RemotePort == dnsServer.Port
            ? Outbound.Direct : Outbound.Reject),
        new DnsBridge((IPEndPoint)tcp.LocalEndpoint, (IPEndPoint)udp.Client.LocalEndPoint!));
    var serving = peer.RunAsync(upstream, stop.Token);
    try
    {
        await VerifySessionAsync(async cache =>
        {
            // 查询客户端不持有会话缓存。只有转发器实际观察到问答才会写入关联。
            var resolver = new DnsResolver(new OutboundConnector());
            using var client = CreateDohClient();
            await QueryAsync("one.one.one.one", https.Address, false);
            await QueryAsync("one.one.one.one", IPAddress.Parse("2606:4700:4700::1111"), false);
            await QueryAsync("stun.cloudflare.com", stun.Address, true);
            Require(peer.DirectConnections == 3 && peer.FailedConnections == 0, "DNS 上游计数不符。");

            async Task QueryAsync(string name, IPAddress expected, bool useTcp)
            {
                using var step = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                step.CancelAfter(TimeSpan.FromSeconds(12));
                var query = resolver.ResolveAsync(name, expected.AddressFamily, dnsServer, Outbound.Direct, useTcp, step.Token);
                var relay = RelayDnsAsync(client, tcp, udp, useTcp, step.Token);
                await Task.WhenAll(query, relay);
                var addresses = await query;
                Require(addresses.Contains(expected) && addresses.All(ip => cache.Lookup(ip) == name),
                    $"{name} 的公网答案或 TUN 域名关联不符。");
                Console.WriteLine($"DNS {(useTcp ? "TCP" : "UDP")} {name} {expected.AddressFamily} " +
                    $"公网应答及 {addresses.Count} 个地址的关联通过。");
            }
        });
    }
    finally
    {
        stop.Cancel();
        await serving;
    }
    upstream.RestoreNetwork();
    Require(peer.ActiveConnections == 0 && peer.FailedConnections == 0 && !upstream.HasNetworkChanges,
        "DNS 上游未正常关闭。");
}

static HttpClient CreateDohClient()
{
    var handler = new SocketsHttpHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        ConnectCallback = async (_, token) =>
        {
            // 使用接管网段之外的固定上游，保留 URL 中的主机名验证证书。
            var socket = await new OutboundConnector().ConnectTcpAsync(Outbound.Direct,
                new IPEndPoint(IPAddress.Parse("1.0.0.1"), 443), token);
            return new NetworkStream(socket, ownsSocket: true);
        }
    };
    var client = new HttpClient(handler) { MaxResponseContentBufferSize = ushort.MaxValue };
    client.DefaultRequestHeaders.Accept.ParseAdd("application/dns-message");
    return client;
}

static async Task RelayDnsAsync(HttpClient client, TcpListener tcp, UdpClient udp, bool useTcp, CancellationToken token)
{
    if (useTcp)
    {
        using var connection = await tcp.AcceptTcpClientAsync(token);
        using var stream = connection.GetStream();
        byte[] prefix = new byte[2];
        await stream.ReadExactlyAsync(prefix, token);
        byte[] query = new byte[BinaryPrimitives.ReadUInt16BigEndian(prefix)];
        await stream.ReadExactlyAsync(query, token);
        byte[] reply = await ExchangeAsync(query);
        BinaryPrimitives.WriteUInt16BigEndian(prefix, checked((ushort)reply.Length));
        await stream.WriteAsync(prefix, token);
        await stream.WriteAsync(reply, token);
    }
    else
    {
        var request = await udp.ReceiveAsync(token);
        await udp.SendAsync(await ExchangeAsync(request.Buffer), request.RemoteEndPoint, token);
    }

    async Task<byte[]> ExchangeAsync(byte[] query)
    {
        using var content = new ByteArrayContent(query);
        content.Headers.ContentType = new("application/dns-message");
        using var response = await client.PostAsync("https://cloudflare-dns.com/dns-query", content, token);
        response.EnsureSuccessStatusCode();
        Require(response.Content.Headers.ContentType?.MediaType == "application/dns-message", "DoH 响应类型无效。");
        return await response.Content.ReadAsByteArrayAsync(token);
    }
}

sealed class DnsBridge(IPEndPoint tcp, IPEndPoint udp) : IOutboundConnector
{
    private readonly OutboundConnector _local = new();

    public ValueTask<Socket> ConnectTcpAsync(Outbound outbound, IPEndPoint target, CancellationToken token) =>
        _local.ConnectTcpAsync(outbound, tcp, token);

    public ValueTask<IUdpAssociation> OpenUdpAsync(Outbound outbound, IPEndPoint target, CancellationToken token) =>
        _local.OpenUdpAsync(outbound, udp, token);
}
