using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using TunPilot.Core;
using TunPilot.Network;
using TunPilot.Routing;
using Xunit;

namespace TunPilot.Tests;

public sealed class ConnectionOwnerTests
{
    private static readonly DateTimeOffset Epoch = DateTimeOffset.UnixEpoch;
    private static readonly ProcessRecord Root = new(new(10, Epoch), @"C:\Tools\launcher.exe");
    private static readonly ProcessRecord Child = new(new(20, Epoch.AddSeconds(1)), @"D:\worker.exe", 10);
    private static readonly ProcessRecord Other = new(new(30, Epoch.AddSeconds(1)), @"D:\worker.exe");
    private static readonly IPAddress Local = IPAddress.Parse("192.0.2.10");
    private static readonly IPAddress Remote = IPAddress.Parse("203.0.113.20");
    private static readonly ConnectionKey Tcp = new(ProtocolType.Tcp, Local, 51001, Remote, 443, Epoch.AddSeconds(5));
    private static readonly ConnectionKey Udp = new(ProtocolType.Udp, Local, 51001, Remote, 443, Tcp.ObservedAt);
    private static readonly ConnectionRow TcpRow = new(Local, 51001, 20, Epoch.AddSeconds(2), Remote, 443);
    private static readonly ConnectionRow UdpRow = new(Local, 51001, 20, Epoch.AddSeconds(2));

    private static RoutingEngine Example() =>
        RoutingEngine.FromFile(Path.Combine(AppContext.BaseDirectory, "examples", "routing.json"));

    [Fact]
    public async Task ExampleMatchesWholeTcpTupleThenReevaluatesRulesOnCacheHit()
    {
        var provider = new ProcessStub(Root, Child, Other);
        await using var monitor = new ProcessMonitor(provider);
        var unrelated = TcpRow with { ProcessId = 30 };
        var table = new Table(unrelated with { LocalPort = 51002 }, unrelated with { LocalAddress = IPAddress.Loopback },
            unrelated with { RemoteAddress = IPAddress.Loopback }, unrelated with { RemotePort = 8443 }, TcpRow);
        var resolver = new ConnectionOwnerResolver(table, monitor, clock: new TestClock());
        var engine = Example();
        var owner = await resolver.ResolveAsync(Tcp);
        Assert.Equal(ConnectionOwnerStatus.Resolved, owner.Status);
        Assert.Equal(Child.Identity, owner.Process?.Identity);
        var decision = engine.Route(owner.ToMetadata("blocked.example.com"));
        Assert.Equal(RoutingDecisionSource.InheritedDirectApp, decision.Source);
        Assert.Equal(1, decision.AncestorDepth);
        Assert.Same(Outbound.Direct, decision.Outbound);

        engine.ReloadJson("""
            { "outbounds": [{"name":"PROXY","type":"socks5","host":"proxy.example","port":1080}],
              "rules": [{"type":"MATCH","outbound":"PROXY"}] }
            """);
        var next = await resolver.ResolveAsync(Tcp);
        Assert.Equal("PROXY", engine.Route(next.ToMetadata()).Outbound.Name);
        Assert.Equal(1, table.Reads);
    }

    [Fact]
    public async Task FirstConnectionBeforeEventRefreshesMissingProcess()
    {
        var provider = new ProcessStub(Root);
        await using var monitor = new ProcessMonitor(provider);
        provider.Records = [Child, Root];
        var resolver = new ConnectionOwnerResolver(new Table(TcpRow), monitor);
        var owner = await resolver.ResolveAsync(Tcp);
        Assert.Equal(Root.Identity, owner.Process?.Parent?.Identity);
        Assert.Equal(2, provider.Captures);
    }

    [Theory]
    [InlineData("192.0.2.10", "203.0.113.10", "0.0.0.0")]
    [InlineData("192.0.2.10", "203.0.113.10", "192.0.2.10")]
    [InlineData("2001:db8::1", "2001:db8::2", "::")]
    [InlineData("fe80::1%2", "fe80::2%2", "fe80::1%2")]
    public async Task UniqueUdpBindingAllowsInheritance(string local, string remote, string binding)
    {
        await using var monitor = new ProcessMonitor(new ProcessStub(Root, Child));
        var key = new ConnectionKey(ProtocolType.Udp, IPAddress.Parse(local), 51001,
            IPAddress.Parse(remote), 3456, Tcp.ObservedAt);
        var table = new Table(UdpRow with { LocalAddress = IPAddress.Parse(binding) },
            UdpRow with { LocalAddress = IPAddress.Parse("fe80::1%3") },
            UdpRow with { LocalPort = 51003 });
        var owner = await new ConnectionOwnerResolver(table, monitor).ResolveAsync(key);
        Assert.Equal(ConnectionOwnerStatus.Resolved, owner.Status);
        Assert.Equal(RoutingDecisionSource.InheritedDirectApp, Example().Route(owner.ToMetadata()).Source);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SharedUdpBindingsNeverLeakCandidateInfoToRules(bool wildcardFirst)
    {
        var wildcard = UdpRow with { LocalAddress = IPAddress.Any, ProcessId = 10 };
        await using var monitor = new ProcessMonitor(new ProcessStub(Root, Child));
        var table = wildcardFirst ? new Table(wildcard, UdpRow) : new Table(UdpRow, wildcard);
        var owner = await new ConnectionOwnerResolver(table, monitor).ResolveAsync(Udp);
        Assert.Equal(ConnectionOwnerStatus.Ambiguous, owner.Status);
        AssertUnknown(owner);
        Assert.Same(Outbound.Reject, Example().Route(owner.ToMetadata("blocked.example.com")).Outbound);
        Assert.Equal("DEFAULT", Example().Route(owner.ToMetadata()).Outbound.Name);
    }

    [Fact]
    public async Task AmbiguousTcpAndStaleBindingsNeverGiveDirectAccess()
    {
        await using var monitor = new ProcessMonitor(new ProcessStub(Root, Child));
        var table = new Table(TcpRow, TcpRow with { ProcessId = 10 });
        var resolver = new ConnectionOwnerResolver(table, monitor);
        var result = await resolver.ResolveAsync(Tcp);
        Assert.Equal(ConnectionOwnerStatus.Ambiguous, result.Status);
        AssertUnknown(result);
        foreach (var time in new DateTimeOffset?[] { null, Epoch, Epoch.AddMinutes(1) })
        {
            table.Rows = [TcpRow with { BoundAt = time }];
            result = await resolver.ResolveAsync(Tcp);
            Assert.Equal(ConnectionOwnerStatus.IdentityMismatch, result.Status);
            AssertUnknown(result);
        }
        table.Rows = [TcpRow with { ProcessId = 0 }];
        Assert.Equal(ConnectionOwnerStatus.NotFound, (await resolver.ResolveAsync(Tcp)).Status);
        table.Rows = [];
        Assert.Equal(ConnectionOwnerStatus.NotFound, (await resolver.ResolveAsync(Tcp)).Status);
        table.Rows = [TcpRow with { ProcessId = 404 }];
        Assert.Equal(ConnectionOwnerStatus.ProcessExited, (await resolver.ResolveAsync(Tcp)).Status);
    }

    [Fact]
    public async Task UdpReuseRechecksBindingsWhileIdentityIsStillCached()
    {
        await using var monitor = new ProcessMonitor(new ProcessStub(Root, Child, Other));
        var table = new Table(UdpRow);
        var resolver = new ConnectionOwnerResolver(table, monitor, clock: new TestClock());
        Assert.Equal(Child.Identity, (await resolver.ResolveAsync(Udp)).Process?.Identity);
        Assert.True(resolver.CanReuseUdpBinding(Udp));
        table.Rows = [UdpRow with { ProcessId = 30, BoundAt = Udp.ObservedAt.AddMilliseconds(1) }];
        Assert.False(resolver.CanReuseUdpBinding(Udp));
        table.Rows = [UdpRow, UdpRow with { LocalAddress = IPAddress.Any, ProcessId = 30 }];
        Assert.False(resolver.CanReuseUdpBinding(Udp));
        table.Rows = [UdpRow with { BoundAt = null }];
        Assert.False(resolver.CanReuseUdpBinding(Udp));
        table.Rows = [];
        Assert.False(resolver.CanReuseUdpBinding(Udp));
    }

    [Fact]
    public async Task ExpiryAndNewObservationInvalidateCachedBindingEvenForLivingProcess()
    {
        var clock = new TestClock();
        await using var monitor = new ProcessMonitor(new ProcessStub(Root, Child, Other));
        var table = new Table(UdpRow);
        var resolver = new ConnectionOwnerResolver(table, monitor, TimeSpan.FromSeconds(1), clock);
        Assert.Equal(Child.Identity, (await resolver.ResolveAsync(Udp)).Process?.Identity);
        table.Rows = [UdpRow with { ProcessId = 30, BoundAt = Epoch.AddSeconds(6) }];
        var reused = new ConnectionKey(ProtocolType.Udp, Local, 51001, Remote, 443, Epoch.AddSeconds(7));
        Assert.Equal(Other.Identity, (await resolver.ResolveAsync(reused)).Process?.Identity);
        clock.Ticks = TimeSpan.TicksPerSecond;
        var expired = await resolver.ResolveAsync(Udp);
        Assert.Equal(ConnectionOwnerStatus.IdentityMismatch, expired.Status);
        AssertUnknown(expired);
        Assert.Equal(3, table.Reads);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CacheHitRechecksExitAndPidReuse(bool reused)
    {
        var provider = new ProcessStub(Root, Child);
        await using var monitor = new ProcessMonitor(provider);
        var table = new Table(TcpRow);
        var resolver = new ConnectionOwnerResolver(table, monitor, clock: new TestClock());
        Assert.Equal(Child.Identity, (await resolver.ResolveAsync(Tcp)).Process?.Identity);
        provider.Records = reused ? [Root, Child with { Identity = new(20, Epoch.AddMinutes(1)) }] : [Root];
        var next = await resolver.ResolveAsync(Tcp);
        Assert.Equal(reused ? ConnectionOwnerStatus.IdentityMismatch : ConnectionOwnerStatus.ProcessExited, next.Status);
        AssertUnknown(next);
        Assert.Equal(1, table.Reads);
    }

    [Fact]
    public async Task UnspecifiedSourceCannotSelectWildcardBindingAndStoppedMonitorDoesNotQueryTables()
    {
        var table = new Table(UdpRow with { LocalAddress = IPAddress.Any }, UdpRow with { ProcessId = 30 });
        var monitor = new ProcessMonitor(new ProcessStub(Root, Child, Other));
        var resolver = new ConnectionOwnerResolver(table, monitor);
        var unknown = new ConnectionKey(ProtocolType.Udp, IPAddress.Any, 51001, Remote, 443, Tcp.ObservedAt);
        AssertUnknown(await resolver.ResolveAsync(unknown));
        await monitor.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => resolver.ResolveAsync(Udp).AsTask());
        Assert.Equal(0, table.Reads);
    }

    [Fact]
    public async Task LiveProcessPathMustAgreeWithTheSnapshot()
    {
        var processes = new ProcessStub(Root);
        await using var monitor = new ProcessMonitor(processes);
        var table = new Table(TcpRow with { ProcessId = 10 });
        var resolver = new ConnectionOwnerResolver(table, monitor, clock: new TestClock());
        var first = await resolver.ResolveAsync(Tcp);
        Assert.Equal(RoutingDecisionSource.DirectApp, Example().Route(first.ToMetadata()).Source);
        processes.Records = [Root with { ProcessPath = @"D:\another.exe" }];
        AssertUnknown(await resolver.ResolveAsync(Tcp));
    }

    [Fact]
    public async Task AccessFailureAndSystemErrorsAreDistinctFromCancellation()
    {
        var processes = new ProcessStub(Root, Child) { ReadError = new Win32Exception(5) };
        await using var monitor = new ProcessMonitor(processes);
        var table = new Table(TcpRow);
        var resolver = new ConnectionOwnerResolver(table, monitor);
        var denied = await resolver.ResolveAsync(Tcp);
        Assert.Equal(ConnectionOwnerStatus.AccessDenied, denied.Status);
        AssertUnknown(denied);
        table.Error = new Win32Exception(122);
        var failure = await resolver.ResolveAsync(Tcp);
        Assert.Equal(ConnectionOwnerStatus.QueryFailed, failure.Status);
        AssertUnknown(failure);
        table.Error = new NotSupportedException();
        Assert.Equal(ConnectionOwnerStatus.Unsupported, (await resolver.ResolveAsync(Tcp)).Status);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => resolver.ResolveAsync(Tcp, new CancellationToken(true)).AsTask());
    }

    [Fact]
    public async Task ConcurrentIpv6ConnectionsDoNotConfusePortsOrScopes()
    {
        var local = IPAddress.Parse("fe80::1%3");
        var remote = IPAddress.Parse("fe80::2%3");
        var row = TcpRow with { LocalAddress = local, RemoteAddress = remote };
        var table = new Table(row, row with { ProcessId = 30, RemotePort = 80 },
            row with { ProcessId = 10, RemoteAddress = IPAddress.Parse("fe80::2%4") });
        await using var monitor = new ProcessMonitor(new ProcessStub(Root, Child, Other));
        var resolver = new ConnectionOwnerResolver(table, monitor);
        await Parallel.ForEachAsync(Enumerable.Range(0, 500), async (index, token) =>
        {
            var key = new ConnectionKey(ProtocolType.Tcp, local, 51001, remote, index % 2 == 0 ? 443 : 80, Tcp.ObservedAt);
            var owner = await resolver.ResolveAsync(key, token);
            Assert.Equal(index % 2 == 0 ? Child.Identity : Other.Identity, owner.Process?.Identity);
        });
    }

    [Fact]
    public void RequiresMatchingAddressFamiliesAndValidPorts()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new ConnectionKey(ProtocolType.Icmp, Local, 1, Remote, 80));
        Assert.Throws<ArgumentException>(() => new ConnectionKey(ProtocolType.Tcp, Local, 1, IPAddress.IPv6Loopback, 80));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ConnectionKey(ProtocolType.Tcp, Local, 0, Remote, 80));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ConnectionKey(ProtocolType.Udp, Local, 1, Remote, 65536));
    }

    private static void AssertUnknown(ConnectionOwnerResult owner)
    {
        var connection = owner.ToMetadata();
        Assert.Null(connection.Process);
        Assert.Null(connection.ProcessName);
        Assert.Null(connection.ProcessPath);
        Assert.NotSame(Outbound.Direct, Example().Route(connection).Outbound);
    }

    private sealed class Table(params ConnectionRow[] rows) : IConnectionTableProvider
    {
        public ConnectionRow[] Rows { get; set; } = rows;
        public Exception? Error { get; set; }
        public int Reads;

        public IReadOnlyList<ConnectionRow> Read(ProtocolType protocol, AddressFamily family, int localPort)
        {
            Interlocked.Increment(ref Reads);
            return Error is null ? Rows : throw Error;
        }
    }
}
