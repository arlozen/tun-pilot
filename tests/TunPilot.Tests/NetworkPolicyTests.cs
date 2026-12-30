using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using TunPilot.Core;
using TunPilot.Dns;
using TunPilot.Network;
using TunPilot.Routing;
using TunPilot.Service;
using Xunit;
using static TunPilot.Tests.ProxyCapabilityTests;

namespace TunPilot.Tests;

public sealed class NetworkPolicyTests
{
    private static string Rules(string dns) => Configuration(Tcp4).Replace("\"rules\":", $$"""
        "directApps":[{"type":"PROCESS-NAME","value":"app.exe"}],
        "dns":{{dns}},"rules":
        """);

    [Theory]
    [InlineData("null")]
    [InlineData("""{"mode":"ProxyTcp"}""")]
    [InlineData("""{"mode":"ProxyTcp","server":"dns.example"}""")]
    [InlineData("""{"mode":"ProxyTcp","server":"::"}""")]
    [InlineData("""{"mode":"ProxyTcp","server":"224.0.0.1"}""")]
    [InlineData("""{"mode":"Observe","server":"192.0.2.1"}""")]
    [InlineData("""{"mode":"Direct"}""")]
    public void InvalidPolicyRejected(string dns) =>
        Assert.Throws<JsonException>(() => RoutingEngine.FromJson(Rules(dns)));

    [Theory]
    [InlineData(ProtocolType.Tcp)]
    [InlineData(ProtocolType.Udp)]
    public void OnlyProxyDnsUsesEffectiveTransportAndAddressFamily(ProtocolType protocol)
    {
        var config = Rules("""{"mode":"ProxyTcp","server":"192.0.2.53"}""");
        var engine = RoutingEngine.FromJson(config);
        ConnectionMetadata dns = new(protocol, 53, IPAddress.IPv6Loopback);
        var plan = engine.Plan(dns);
        Assert.Equal(Outbound.Direct, engine.Route(new(protocol, 53, IPAddress.IPv6Loopback, processName: "app.exe")).Outbound);
        Assert.True(engine.Route(new(protocol, 443, IPAddress.IPv6Loopback)).CapabilityDenied);
        engine.ReloadJson(config.Replace("192.0.2.53", "2001:db8::53"));
        Assert.True(engine.Route(dns).CapabilityDenied);
        Assert.Equal(IPAddress.Parse("192.0.2.53"), Assert.IsType<Outbound.DnsTcp>(plan.Select(null)).Server);
        engine.ReloadJson(Rules("""{"mode":"Reject"}"""));
        Assert.Equal(Outbound.Reject, engine.Route(dns).Outbound);
        Assert.False(engine.Route(dns).CapabilityDenied);
        engine.ReloadJson(config.Replace("\"rules\":[", "\"rules\":[{\"type\":\"DST-PORT\",\"value\":\"53\",\"outbound\":\"REJECT\"},"));
        Assert.Equal(Outbound.Reject, engine.Route(dns).Outbound);
    }

    [Fact]
    public void ExplicitUdpProxyKeepsPriorityAndOnlyFinalDenialsCount()
    {
        var config = Configuration(Tcp4)
            .Replace("\"outbounds\":[", "\"outbounds\":[{\"name\":\"second\",\"host\":\"192.0.2.2\",\"type\":\"socks5\",\"port\":1080},")
            .Replace("\"rules\":[", "\"rules\":[{\"type\":\"NETWORK\",\"value\":\"UDP\",\"outbound\":\"second\"},");
        var engine = RoutingEngine.FromJson(config);
        var history = new RouteHistory();
        ConnectionMetadata flow = new(ProtocolType.Udp, 443, IPAddress.IPv6Loopback);
        Assert.Equal("second", engine.Route(flow).Outbound.Name);
        engine.ReloadJson(Configuration(Tcp4));
        var plan = history.Plan(engine, flow, ConnectionOwnerStatus.NotFound);
        Assert.Equal(0, history.CapabilityDenied);
        Assert.Equal(Outbound.Reject, plan.Select(null));
        Assert.Equal(1, history.CapabilityDenied);
        Assert.Equal(1, history.UdpDenied);
        Assert.Equal(1, history.Ipv6Denied);
        Assert.Equal("REJECT", Assert.Single(history.Read()).Outbound);
    }
}

public sealed partial class TunForwarderTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ProxyDnsOutageDoesNotDiscardQueuedQuestions(bool timeout)
    {
        var server = IPAddress.Parse("192.0.2.53");
        var key = new ConnectionKey(ProtocolType.Udp, server, 53, IPAddress.Parse("192.0.2.1"),
            49000, DateTimeOffset.UnixEpoch);
        var query = DnsMessage.CreateQuery("site.example", AddressFamily.InterNetwork, out _);
        var proxy = new Outbound.Socks5("proxy", "proxy.example", 1080);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var forwarder = new TunForwarder((_, _) => ValueTask.FromResult(new OutboundPlan(new Outbound.DnsTcp(proxy, server))),
            _connector, new ForwardingOptions { ConnectTimeout = TimeSpan.FromMilliseconds(500) })
        {
            ExchangeDns = async (selected, _, packet, token) =>
            {
                Assert.Same(proxy, selected);
                if (started.TrySetResult())
                {
                    await release.Task.WaitAsync(token);
                    throw new IOException("proxy unavailable");
                }
                return DnsSamples.Reply(packet.ToArray());
            }
        };
        _running = forwarder.RunAsync(_outgoing.Take, bytes => _replies.Writer.TryWrite(bytes), Token);
        _outgoing.Add(TransportPacket.Udp(key, query));
        await started.Task.WaitAsync(Token);
        query[0] ^= 1;
        _outgoing.Add(TransportPacket.Udp(key, query));
        while (_outgoing.Count != 0)
            await Task.Delay(5, Token);
        if (!timeout)
            release.SetResult();
        Assert.Equal(DnsSamples.Reply(query), (await ReadAsync(key)).Payload.ToArray());
        Assert.Equal(1, forwarder.FailedDnsQueries);
        Assert.Equal(1, forwarder.FailedConnections);
        Assert.Equal(1, forwarder.ConvertedDnsQueries);
        Assert.Equal("Connected", forwarder.LastProxyAttempt);
        Assert.Equal(0, forwarder.DirectConnections);
        Assert.Equal(0, _connector.Attempts);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RedirectedDnsChecksActualServerAndReroutesEachQuery(bool trusted)
    {
        var server = IPAddress.Parse("192.0.2.53");
        var clientServer = IPAddress.Parse("2001:db8::53");
        var cache = new DnsAssociationCache(trustedServers: [trusted ? server : clientServer]);
        var proxy = new Outbound.Socks5("proxy", "proxy.example", 1080);
        var key = new ConnectionKey(ProtocolType.Udp, clientServer, 53,
            IPAddress.Parse("2001:db8::1"), 49000, DateTimeOffset.UnixEpoch);
        var query = DnsMessage.CreateQuery("site.example", AddressFamily.InterNetwork, out _);
        var reply = DnsSamples.Reply(query, DnsSamples.Record(1, 60, DnsSamples.Address.GetAddressBytes()));
        int attempts = 0;
        var forwarder = new TunForwarder((_, _) => ValueTask.FromResult(new OutboundPlan(
            ++attempts == 1 ? new Outbound.DnsTcp(proxy, server) : Outbound.Reject)), _connector)
        {
            ObserveDns = cache.Observe,
            ExchangeDns = (selected, ip, packet, _) =>
            {
                Assert.Same(proxy, selected);
                Assert.Equal(server, ip);
                Assert.Equal(query, packet.ToArray());
                return ValueTask.FromResult(reply);
            }
        };
        _running = forwarder.RunAsync(_outgoing.Take, bytes => _replies.Writer.TryWrite(bytes), Token);
        _outgoing.Add(TransportPacket.Udp(key, query));
        _outgoing.Add(TransportPacket.Udp(key, query));
        Assert.Equal(reply, (await ReadAsync(key)).Payload.ToArray());
        await WaitEmptyAsync(forwarder);
        Assert.Equal(trusted ? "site.example" : null, cache.Lookup(DnsSamples.Address));
        Assert.Equal(1, forwarder.ConvertedDnsQueries);
        Assert.Equal(1, forwarder.ProxiedConnections);
        Assert.Equal(1, forwarder.RejectedConnections);
        Assert.Equal(0, _connector.Attempts);
    }
}
