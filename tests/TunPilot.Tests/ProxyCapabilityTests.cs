using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using TunPilot.Core;
using TunPilot.Proxy;
using TunPilot.Routing;
using Xunit;

namespace TunPilot.Tests;

public sealed class ProxyCapabilityTests
{
    internal const string Tcp4 = """{"tcp4":true,"udp4":false,"tcp6":false,"udp6":false}""";
    internal static string Configuration(string value) => $$"""
        {
          "outbounds":[{"type":"socks5","name":"primary","host":"proxy.example","port":1080,"capabilities":{{value}}}],
          "rules":[{"type":"MATCH","outbound":"primary"}]
        }
        """;

    [Theory]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("""{"tcp4":true}""")]
    [InlineData("""{"tcp4":1,"udp4":true,"tcp6":true,"udp6":true}""")]
    [InlineData("""{"tcp4":true,"udp4":true,"tcp6":true,"udp6":true,"unknown":true}""")]
    [InlineData("""{"tcp4":true,"udp4":true,"tcp6":true,"udp6":true,"udp6":false}""")]
    public void ExplicitDeclarationMustBeComplete(string value) =>
        Assert.Throws<JsonException>(() => RoutingEngine.FromJson(Configuration(value)));

    [Fact]
    public void ReloadReplacesDeclarationsWithoutChangingPreviousPlans()
    {
        var engine = RoutingEngine.FromJson(Configuration(Tcp4));
        var plan = engine.Plan(new(ProtocolType.Tcp, 443, IPAddress.Loopback));
        engine.ReloadJson(Configuration(Tcp4.Replace("false", "true")));
        Assert.Equal(new ProxyCapabilities(true, false, false, false),
            Assert.IsType<Outbound.Socks5>(plan.Select(null)).Capabilities);
        Assert.Equal(new ProxyCapabilities(true, true, true, true), Assert.Single(engine.Proxies).Capabilities);
        engine.ReloadJson(Configuration(Tcp4).Replace(",\"capabilities\":" + Tcp4, ""));
        Assert.Null(Assert.Single(engine.Proxies).Capabilities);
    }

    [Theory]
    [InlineData(ProtocolType.Udp, "192.0.2.1")]
    [InlineData(ProtocolType.Udp, "2001:db8::1")]
    [InlineData(ProtocolType.Tcp, "2001:db8::1")]
    public async Task ConnectorBlocksBeforeProxyLookup(ProtocolType protocol, string address)
    {
        var proxy = Assert.Single(RoutingEngine.FromJson(Configuration(Tcp4)).Proxies);
        var connector = new OutboundConnector(lookup: _ => throw new InvalidOperationException());
        var target = new IPEndPoint(IPAddress.Parse(address), 443);
        if (protocol == ProtocolType.Udp)
            await Assert.ThrowsAsync<NotSupportedException>(async () => await connector.OpenUdpAsync(proxy, target));
        else
            await Assert.ThrowsAsync<NotSupportedException>(async () => await connector.ConnectTcpAsync(proxy, target));
    }
}
