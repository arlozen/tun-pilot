using System.Net;
using System.Net.Sockets;
using TunPilot.Core;
using TunPilot.Dns;
using TunPilot.Network;
using TunPilot.Routing;
using Xunit;
using static TunPilot.Network.WindowsSocketRouting;
using static TunPilot.Network.WindowsTunNetwork;

namespace TunPilot.Tests;

public sealed class ForwardingRouteTests
{
    [Fact]
    public void EgressPrefersLongestEligiblePrefixThenCombinedCost()
    {
        var tunnel = PathVia(1, 32, 0, 0);
        var shortest = PathVia(2, 0, 1, 1);
        var expensive = PathVia(3, 24, 1, 50);
        var best = PathVia(4, 24, 5, 5);
        var overflow = PathVia(5, 24, uint.MaxValue, 3);
        Assert.Same(best, Choose([tunnel, shortest, expensive, overflow, best], 1));
        Assert.Same(shortest, Choose([tunnel, shortest], 1));
        Assert.Null(Choose([tunnel], 1));
        Assert.Null(Choose([], 1));
    }

    private static Candidate PathVia(uint index, byte prefix, uint routeMetric, uint interfaceMetric) =>
        new(new RouteRow { InterfaceIndex = index, InterfaceLuid = index, PrefixLength = prefix, Metric = routeMetric },
            SockaddrInet.From(IPAddress.Parse("192.0.2.1")), interfaceMetric);

    [Fact]
    public async Task ReloadDoesNotModifyPreviousProxySnapshotOrResolveNewNamesDuringTakeover()
    {
        const string configuration = """
            {
              "outbounds": [{"type":"socks5","name":"proxy","host":"192.0.2.2","port":1080}],
              "rules": [{"type":"MATCH","outbound":"proxy"}]
            }
            """;
        var engine = RoutingEngine.FromJson(configuration);
        var original = engine.Proxies;
        var addresses = await ProxyAddressBook.ResolveAsync(original);
        engine.ReloadJson(configuration.Replace("192.0.2.2", "PROXY.example."));
        Assert.Equal("192.0.2.2", Assert.Single(original).Host);
        var proxy = Assert.Single(engine.Proxies);
        Assert.Equal("proxy.example", proxy.Host);
        Assert.Equal(proxy, engine.Route(new ConnectionMetadata(ProtocolType.Udp, 53, IPAddress.Loopback)).Outbound);
        Assert.Throws<IOException>(() => addresses.Lookup(proxy.Host));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ProxyAddressBook.ResolveAsync(engine.Proxies, new CancellationToken(true)));
    }
}
