using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using TunPilot.Network;
using Xunit;

namespace TunPilot.Tests;

public sealed class TunNetworkTests
{
    private static readonly TunAddress V4 = new(IPAddress.Parse("192.0.2.1"), 30);
    private static readonly TunAddress V6 = new(IPAddress.Parse("2001:db8::1"), 126);
    private static TunNetworkConfiguration DualStack => new() { Addresses = [V4, V6] };

    [Theory]
    [InlineData(22, "192.0.3.255")]
    [InlineData(30, "192.0.2.3")]
    [InlineData(31, null)]
    [InlineData(32, null)]
    public void BroadcastFollowsAppliedPrefixAndIsClearedOnRestore(int prefix, string? expected)
    {
        using var owner = Start();
        owner.ConfigureNetwork(new() { Addresses = [V6, new(V4.Address, prefix)] }, new NetworkStub());
        Assert.Equal(expected, owner.Ipv4Broadcast?.ToString());
        owner.RestoreNetwork();
        Assert.Null(owner.Ipv4Broadcast);
    }

    [Theory]
    [InlineData("192.0.2.2", 4)]
    [InlineData("2001:db8:1234:5678:abcd:ef01:2345:6789", 8)]
    public void NativeAddressUsesWindowsLayoutAndNetworkByteOrder(string value, int offset)
    {
        var address = IPAddress.Parse(value);
        var socket = WindowsTunNetwork.SockaddrInet.From(address);
        Assert.Equal(address, socket.ToAddress());
        var row = new WindowsTunNetwork.AddressRow { Address = socket, InterfaceLuid = 123, OnLinkPrefixLength = 27 };
        var bytes = MemoryMarshal.AsBytes(new ReadOnlySpan<WindowsTunNetwork.AddressRow>(in row));
        Assert.Equal(80, bytes.Length);
        Assert.Equal((ushort)address.AddressFamily, BitConverter.ToUInt16(bytes));
        Assert.True(bytes[offset..].StartsWith(address.GetAddressBytes()));
        Assert.Equal(123ul, BitConverter.ToUInt64(bytes[32..]));
        Assert.Equal(27, bytes[60]);
    }

    [Theory]
    [InlineData("192.0.2.1", 0)]
    [InlineData("192.0.2.1", 33)]
    [InlineData("192.0.2.3", 30)]
    [InlineData("192.0.2.0", 24)]
    [InlineData("127.1.2.3", 8)]
    [InlineData("0.0.0.0", 32)]
    [InlineData("224.0.0.1", 32)]
    [InlineData("169.254.1.1", 16)]
    [InlineData("2001:db8::1", 129)]
    [InlineData("2001:db8::1%2", 64)]
    [InlineData("fe80::1", 64)]
    [InlineData("::", 128)]
    [InlineData("::1", 128)]
    [InlineData("::ffff:192.0.2.1", 128)]
    [InlineData("ff02::1", 64)]
    public void InvalidAddressFailsBeforeWritingEitherFamily(string value, int prefix)
    {
        using var owner = Start();
        var network = new NetworkStub();
        var second = new TunAddress(IPAddress.Parse(value), prefix);
        var first = value.Contains(':') ? V4 : V6;
        Assert.ThrowsAny<ArgumentException>(() => owner.ConfigureNetwork(new() { Addresses = [first, second] }, network));
        Assert.Empty(network.Calls);
    }

    [Theory]
    [InlineData("192.0.2.1", 31, "192.0.2.0/31")]
    [InlineData("192.0.2.1", 32, "192.0.2.1/32")]
    [InlineData("2001:db8::fe", 123, "2001:db8::e0/123")]
    [InlineData("2001:db8::1", 128, "2001:db8::1/128")]
    public void ConnectedPrefixKeepsOnlyNetworkBits(string value, int prefix, string expected)
    {
        var address = new TunAddress(IPAddress.Parse(value), prefix);
        Assert.Equal(IPNetwork.Parse(expected), address.ConnectedNetwork());
    }

    [Fact]
    public void RequiresUniqueFamiliesAndActiveCreator()
    {
        var network = new NetworkStub();
        using var owner = new WintunAdapter("Test", true, new WintunAdapterTests.WintunStub());
        Assert.Throws<InvalidOperationException>(() => owner.ConfigureNetwork(DualStack, network));
        using var opened = Start(create: false);
        Assert.Throws<InvalidOperationException>(() => opened.ConfigureNetwork(DualStack, network));
        owner.StartSession();
        Assert.Throws<ArgumentException>(() => owner.ConfigureNetwork(new() { Addresses = [] }, network));
        Assert.Throws<ArgumentException>(() => owner.ConfigureNetwork(new() { Addresses = [V4, V4] }, network));
        owner.Dispose();
        Assert.Throws<ObjectDisposedException>(() => owner.ConfigureNetwork(DualStack, network));
        Assert.Empty(network.Calls);
    }

    [Fact]
    public void RestoreIsIdempotentAndAllowsReconfigurationOnSameSession()
    {
        using var owner = Start();
        var network = new NetworkStub();
        owner.ConfigureNetwork(DualStack, network);
        Assert.True(owner.HasNetworkChanges);
        Assert.Throws<InvalidOperationException>(() => owner.ConfigureNetwork(DualStack, network));
        owner.RestoreNetwork();
        owner.RestoreNetwork();
        Assert.False(owner.HasNetworkChanges);
        Assert.True(owner.IsSessionActive);
        Assert.Equal(["+192.0.2.1/30", "+2001:db8::1/126", "?192.0.2.1", "?2001:db8::1",
            "-2001:db8::1/126", "-192.0.2.1/30"], network.Calls);

        network.Calls.Clear();
        owner.ConfigureNetwork(new() { Addresses = [V4] }, network);
        owner.StopSession();
        owner.StopSession();
        Assert.Equal(["+192.0.2.1/30", "?192.0.2.1", "-192.0.2.1/30"], network.Calls);
        Assert.False(owner.HasNetworkChanges);
    }

    [Fact]
    public void FailedCreationOnlyRevertsSuccessfulWrites()
    {
        using var owner = Start();
        var network = new NetworkStub { Conflict = V6 };
        var error = Assert.Throws<Win32Exception>(() => owner.ConfigureNetwork(DualStack, network));
        Assert.Equal(5010, error.NativeErrorCode);
        Assert.False(owner.HasNetworkChanges);
        Assert.Equal(["+192.0.2.1/30", "+2001:db8::1/126", "-192.0.2.1/30"], network.Calls);
    }

    [Fact]
    public void CancellationDuringDetectionRollsBackWithoutCancellingCleanup()
    {
        using var owner = Start();
        using var stop = new CancellationTokenSource();
        var network = new NetworkStub
        {
            Detect = () => { stop.Cancel(); return DuplicateAddressDetectionState.Tentative; }
        };
        Assert.Throws<OperationCanceledException>(() => owner.ConfigureNetwork(DualStack, network, stop.Token));
        Assert.Equal(["+192.0.2.1/30", "+2001:db8::1/126", "?192.0.2.1", "-2001:db8::1/126", "-192.0.2.1/30"],
            network.Calls);
        Assert.False(owner.HasNetworkChanges);
    }

    [Fact]
    public void BothErrorsAreVisibleAndRetryOnlyRemovesPendingChanges()
    {
        using var owner = Start();
        var network = new NetworkStub { Detect = () => DuplicateAddressDetectionState.Duplicate, Locked = V6 };
        var error = Assert.Throws<AggregateException>(() => owner.ConfigureNetwork(DualStack, network));
        Assert.Collection(error.InnerExceptions, e => Assert.IsType<InvalidOperationException>(e),
            e => Assert.IsType<Win32Exception>(e));
        Assert.True(owner.HasNetworkChanges);
        Assert.Equal("-192.0.2.1/30", network.Calls.Last());
        Assert.Throws<AggregateException>(() => owner.StopSession());
        Assert.False(owner.IsSessionActive);
        Assert.Throws<InvalidOperationException>(() => owner.StartSession());
        network.Locked = null;
        network.Calls.Clear();
        owner.RestoreNetwork();
        Assert.Equal(["-2001:db8::1/126"], network.Calls);
        owner.StartSession();
    }

    [Fact]
    public void DisposalClosesOwnerEvenWhenRecoveryFails()
    {
        var api = new WintunAdapterTests.WintunStub();
        var owner = new WintunAdapter("Test", true, api);
        owner.StartSession();
        var network = new NetworkStub { Locked = V4 };
        owner.ConfigureNetwork(DualStack, network);
        Assert.Throws<AggregateException>(() => owner.Dispose());
        owner.Dispose();
        Assert.Equal(["end 3", "close 1"], api.Calls.TakeLast(2));
        Assert.Equal(["-2001:db8::1/126", "-192.0.2.1/30"], network.Calls.TakeLast(2));
    }

    [Fact]
    public void RouteFailureRollsBackEarlierRoutesThenAddresses()
    {
        using var owner = Start();
        var network = new NetworkStub { RouteConflict = IPNetwork.Parse("128.0.0.0/1") };
        var configuration = new TunNetworkConfiguration
        {
            Addresses = [V4, V6],
            Routes = [IPNetwork.Parse("2001:db8:1::/64"), IPNetwork.Parse("0.0.0.0/0")],
            RouteMetric = 17
        };
        Assert.Throws<Win32Exception>(() => owner.ConfigureNetwork(configuration, network));
        Assert.False(owner.HasNetworkChanges);
        Assert.Equal(["+192.0.2.1/30", "+2001:db8::1/126", "?192.0.2.1", "?2001:db8::1",
            "+2001:db8:1::/64@17", "+0.0.0.0/1@17", "+128.0.0.0/1@17",
            "-0.0.0.0/1@17", "-2001:db8:1::/64@17", "-2001:db8::1/126", "-192.0.2.1/30"], network.Calls);
    }

    [Fact]
    public void CancellationOnLastRouteStillUndoesAllChanges()
    {
        using var owner = Start();
        using var cancel = new CancellationTokenSource();
        var network = new NetworkStub { OnRouteAdded = cancel.Cancel };
        var configuration = new TunNetworkConfiguration
        {
            Addresses = [V6], Routes = [IPNetwork.Parse("2001:db8:42::/64")]
        };
        Assert.Throws<OperationCanceledException>(() => owner.ConfigureNetwork(configuration, network, cancel.Token));
        Assert.False(owner.HasNetworkChanges);
        Assert.Equal(["+2001:db8::1/126", "?2001:db8::1", "+2001:db8:42::/64@1",
            "-2001:db8:42::/64@1", "-2001:db8::1/126"], network.Calls);
    }

    [Fact]
    public void RestoreUsesOriginalPrefixesAfterCallerChangesCollections()
    {
        var routes = new[] { IPNetwork.Parse("198.51.100.0/24") };
        var addresses = new[] { V4 };
        var network = new NetworkStub();
        using var owner = Start();
        owner.ConfigureNetwork(new() { Addresses = addresses, Routes = routes }, network);
        addresses[0] = V6;
        routes[0] = IPNetwork.Parse("203.0.113.0/24");
        owner.Dispose();
        Assert.Equal(["-198.51.100.0/24@1", "-192.0.2.1/30"], network.Calls.TakeLast(2));
    }

    [Theory]
    [InlineData("192.0.2.1/32")]
    [InlineData("192.0.2.0/24")]
    [InlineData("0.0.0.0/1")]
    [InlineData("128.0.0.0/1")]
    public void ConflictsAreDetectedBeforeAnyWrite(string conflict)
    {
        var network = new NetworkStub();
        network.Existing.Add(IPNetwork.Parse(conflict));
        using var owner = Start();
        Assert.Throws<InvalidOperationException>(() => owner.ConfigureNetwork(new()
        {
            Addresses = [V4], Routes = [IPNetwork.Parse("0.0.0.0/0")]
        }, network));
        Assert.Empty(network.Calls);
    }

    private static WintunAdapter Start(bool create = true)
    {
        var adapter = new WintunAdapter("Test", create, new WintunAdapterTests.WintunStub());
        adapter.StartSession();
        return adapter;
    }

    private sealed class NetworkStub : ITunNetwork
    {
        public List<string> Calls { get; } = [];
        public TunAddress? Conflict { get; init; }
        public TunAddress? Locked { get; set; }
        public HashSet<IPNetwork> Existing { get; } = [];
        public IPNetwork? RouteConflict { get; init; }
        public Action? OnRouteAdded { get; init; }
        public Func<DuplicateAddressDetectionState> Detect { get; init; } = () => DuplicateAddressDetectionState.Preferred;

        public IReadOnlySet<IPNetwork> ReadRoutes() => Existing;

        public void CreateRoute(ulong luid, IPNetwork route, ushort metric)
        {
            Assert.Equal(123ul, luid);
            Calls.Add($"+{route}@{metric}");
            if (route == RouteConflict)
                throw new Win32Exception(5010);
            OnRouteAdded?.Invoke();
        }

        public void DeleteRoute(ulong luid, IPNetwork route, ushort metric)
        {
            Assert.Equal(123ul, luid);
            Calls.Add($"-{route}@{metric}");
        }

        public void CreateAddress(ulong luid, TunAddress address)
        {
            Assert.Equal(123ul, luid);
            Calls.Add($"+{address.Address}/{address.PrefixLength}");
            if (address == Conflict)
                throw new Win32Exception(5010);
        }

        public DuplicateAddressDetectionState GetAddressState(ulong luid, TunAddress address)
        {
            Assert.Equal(123ul, luid);
            Calls.Add($"?{address.Address}");
            return Detect();
        }

        public void DeleteAddress(ulong luid, TunAddress address)
        {
            Assert.Equal(123ul, luid);
            Calls.Add($"-{address.Address}/{address.PrefixLength}");
            if (address == Locked)
                throw new Win32Exception(5);
        }
    }
}
