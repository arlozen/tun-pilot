using System.Net;
using TunPilot.Network;
using Xunit;

namespace TunPilot.Tests;

public sealed class TunRoutePlanTests
{
    private static readonly TunAddress V4 = new(IPAddress.Parse("192.0.2.1"), 30);
    private static readonly TunAddress V6 = new(IPAddress.Parse("2001:db8:5::1"), 126);

    [Fact]
    public void DefaultsAreSplitAndNoRouteIsImplicit()
    {
        Assert.Empty(Plan([]));
        var plan = Plan(["0.0.0.0/0", "::/0"], existing: ["0.0.0.0/0", "::/0", "10.0.0.0/8", "fe80::/64"]);
        Assert.Equal(["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"], plan.Select(route => route.ToString()));
    }

    [Theory]
    [InlineData("198.51.100.0/24", "198.51.100.", "198.51.100.17/32", "198.51.100.64/26")]
    [InlineData("2001:db8:1::/120", "2001:db8:1::", "2001:db8:1::11/128", "2001:db8:1::40/122")]
    public void ExclusionsLeaveExactlyOneRoutePerRemainingDestination(string take, string prefix,
        string upstream, string bypass)
    {
        var plan = Plan([take], [upstream, bypass, upstream]);
        foreach (var item in plan)
        {
            Assert.True(IPNetwork.Parse(take).Contains(item.BaseAddress));
            Assert.True(item.PrefixLength > IPNetwork.Parse(take).PrefixLength);
        }
        for (int i = 0; i < 256; i++)
        {
            var destination = IPAddress.Parse(prefix + (prefix.Contains(':') ? i.ToString("x") : i.ToString()));
            int expected = i is 17 or >= 64 and < 128 ? 0 : 1;
            Assert.Equal(expected, plan.Count(route => route.Contains(destination)));
        }
    }

    [Fact]
    public void SplittingDoesNotOverrideMoreSpecificRoutesOrConnectedSubnets()
    {
        var plan = Plan(["0.0.0.0/0"], ["10.1.2.3/32", "192.0.2.5/32"], ["10.0.0.0/8"]);
        Assert.DoesNotContain(plan, route => route.Contains(IPAddress.Parse("10.1.2.4")));
        Assert.DoesNotContain(plan, route => route.Contains(IPAddress.Parse("192.0.2.1")));
        Assert.DoesNotContain(plan, route => route.Contains(IPAddress.Parse("192.0.2.5")));
        Assert.Contains(plan, route => route.Contains(IPAddress.Parse("192.0.2.4")));
        Assert.Contains(plan, route => route.Contains(IPAddress.Parse("11.1.2.3")));
    }

    [Fact]
    public void HostBypassHandlesBothEndsOfTheIpv6AddressSpace()
    {
        var plan = Plan(["::/0"], ["::/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"]);
        Assert.Equal(254, plan.Count);
        Assert.DoesNotContain(plan, route => route.Contains(IPAddress.IPv6Any));
        Assert.Contains(IPNetwork.Parse("::1/128"), plan);
        Assert.Contains(IPNetwork.Parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/128"), plan);
    }

    [Fact]
    public void InvalidOrAmbiguousPlansFail()
    {
        Assert.Throws<ArgumentException>(() => Plan(["192.0.2.0/30"]));
        Assert.Throws<ArgumentException>(() => Plan(["198.51.100.0/24", "198.51.100.1/32"]));
        Assert.Throws<ArgumentException>(() => Plan(["0.0.0.0/0"], ["192.0.2.2/32"]));
        Assert.Throws<ArgumentException>(() => Plan(["198.51.100.0/24"], ["203.0.113.0/24"]));
        Assert.Throws<ArgumentException>(() => Plan(["::ffff:198.51.100.0/120"]));
        Assert.Throws<ArgumentException>(() => Plan(["::/0"], ["198.51.100.0/24"]));
        Assert.Throws<ArgumentException>(() => TunRoutePlan.Build(new()
        {
            Addresses = [V4], Routes = [IPNetwork.Parse("::/0")]
        }, new HashSet<IPNetwork>()));
    }

    private static IReadOnlyList<IPNetwork> Plan(string[] routes, string[]? exclude = null, string[]? existing = null)
    {
        var configuration = new TunNetworkConfiguration
        {
            Addresses = [V4, V6],
            Routes = routes.Select(IPNetwork.Parse).ToArray(),
            ExcludedRoutes = (exclude ?? []).Select(IPNetwork.Parse).ToArray()
        };
        return TunRoutePlan.Build(configuration.Snapshot(), (existing ?? []).Select(IPNetwork.Parse).ToHashSet());
    }
}
