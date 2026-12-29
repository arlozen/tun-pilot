using System.ComponentModel;
using TunPilot.Core;
using TunPilot.Network;
using Xunit;

namespace TunPilot.Tests;

public sealed class ProcessMonitorTests
{
    private static readonly DateTimeOffset Epoch = DateTimeOffset.UnixEpoch;
    private static readonly ProcessRecord Root = new(new(11, Epoch), @"C:\Tools\launcher.exe");
    private static readonly ProcessRecord Child = new(new(22, Epoch.AddSeconds(1)), @"C:\worker.exe", 11);
    private static readonly ProcessRecord Helper = new(new(33, Epoch.AddSeconds(2)), @"C:\helper.exe", 22);

    [Fact]
    public void UnorderedSnapshotReconcilesMissingExitsAndPreservesConfirmedParents()
    {
        var tree = new ProcessTree();
        tree.Synchronize([Helper, Child, Root]);
        var before = tree.Find(Helper.Identity);
        Assert.Equal(Root.Identity, before?.Parent?.Parent?.Identity);

        var other = new ProcessRecord(new(11, Epoch.AddSeconds(3)), @"D:\other.exe");
        tree.Synchronize([other, Helper]);
        Assert.Null(tree.Find(Root.Identity));
        Assert.Null(tree.Find(Child.Identity));
        Assert.Same(before, tree.Find(Helper.Identity));
        Assert.Null(tree.Find(other.Identity)?.Parent);
        tree.Synchronize([]);
        Assert.Null(tree.Find(Helper.Identity));
    }

    [Fact]
    public void ReconciliationRequiresAnOlderParentAndDoesNotAttachToAReusedPid()
    {
        var tree = new ProcessTree();
        tree.Synchronize([Child, Root with { Identity = new(11, Child.Identity.StartTime) }]);
        Assert.Null(Assert.IsType<ProcessSnapshot>(tree.Find(Child.Identity)).Parent);
        tree.Synchronize([Child, Root with { Identity = new(11, Epoch.AddSeconds(3)) }]);
        Assert.Null(Assert.IsType<ProcessSnapshot>(tree.Find(Child.Identity)).Parent);
    }

    [Fact]
    public async Task SubscribesBeforeInitialCaptureThenDrainsStartAndExitEvents()
    {
        var events = new Events();
        var provider = new ProcessStub(Root);
        provider.DuringCapture = () =>
        {
            provider.Records = [Child, Root];
            events.Start(Child);
        };
        await using var monitor = new ProcessMonitor(provider, events);
        await Until(() => monitor.Tree.Find(Child.Identity) is not null);
        Assert.Equal(ProcessMonitorMode.EventsAndSnapshots, monitor.Mode);
        Assert.Equal(Root.Identity, monitor.Tree.Find(Child.Identity)?.Parent?.Identity);

        provider.Records = [Child];
        events.Exit(Root, Epoch.AddSeconds(2));
        await Until(() => monitor.Tree.Find(Root.Identity) is null);
        Assert.Equal(Root.Identity, monitor.Tree.Find(Child.Identity)?.Parent?.Identity);
        Assert.Equal(1, provider.Captures);
    }

    [Fact]
    public async Task OutOfOrderStartReconcilesTreeAndDelayedExitCannotRemoveNewPid()
    {
        var events = new Events();
        var provider = new ProcessStub();
        await using var monitor = new ProcessMonitor(provider, events);
        provider.Records = [Helper, Child, Root];
        events.Start(Helper);
        await Until(() => monitor.Tree.Find(Helper.Identity)?.Parent?.Parent?.Identity == Root.Identity);
        var replacement = new ProcessRecord(new(11, Epoch.AddSeconds(4)), @"C:\replacement.exe");
        provider.Records = [replacement, Child, Helper];
        events.Start(replacement);
        await Until(() => monitor.Tree.Find(replacement.Identity) is not null);
        events.Exit(Root, Epoch.AddSeconds(3));
        events.Start(Root);
        provider.Records = [replacement, Helper];
        events.Exit(Child, Epoch.AddSeconds(5));
        await Until(() => monitor.Tree.Find(Child.Identity) is null);
        Assert.NotNull(monitor.Tree.Find(replacement.Identity));
        Assert.Equal(Root.Identity, monitor.Tree.Find(Helper.Identity)?.Parent?.Parent?.Identity);
    }

    [Fact]
    public async Task StaleCachedParentCannotGrantInheritanceToANewChild()
    {
        var provider = new ProcessStub(Root);
        var events = new Events();
        await using var monitor = new ProcessMonitor(provider, events);
        var replacement = new ProcessRecord(new(11, Epoch.AddMilliseconds(500)), @"D:\another.exe");
        provider.Records = [Child, replacement];
        events.Start(Child);
        await Until(() => monitor.Tree.Find(Child.Identity) is not null);
        Assert.Equal(replacement.Identity, monitor.Tree.Find(Child.Identity)?.Parent?.Identity);
    }

    [Fact]
    public async Task UnavailableEtwFallsBackToSnapshotsAndRecoversAfterFailedRefresh()
    {
        var clock = new TestClock();
        var events = new Events { Unavailable = true };
        var provider = new ProcessStub(Root);
        await using var monitor = new ProcessMonitor(provider, events, clock: clock);
        Assert.Equal(ProcessMonitorMode.SnapshotsOnly, monitor.Mode);
        Assert.IsType<UnauthorizedAccessException>(monitor.EventError);

        provider.CaptureError = new Win32Exception(5);
        clock.Tick();
        await Until(() => monitor.SnapshotError is not null);
        Assert.NotNull(monitor.Tree.Find(Root.Identity));

        provider.CaptureError = null;
        provider.Records = [Child, Root];
        clock.Tick();
        await Until(() => monitor.SnapshotError is null && monitor.Tree.Find(Child.Identity) is not null);
        Assert.Equal(Root.Identity, monitor.Tree.Find(Child.Identity)?.Parent?.Identity);
    }

    [Fact]
    public async Task ReaderFailureRequestsRefreshAndDisposeReleasesResources()
    {
        var provider = new ProcessStub(Root);
        var events = new Events();
        var clock = new TestClock();
        var monitor = new ProcessMonitor(provider, events, clock: clock);
        provider.Records = [];
        events.Disconnect();
        await Until(() => monitor.Tree.Find(Root.Identity) is null);
        Assert.Equal(ProcessMonitorMode.SnapshotsOnly, monitor.Mode);
        Assert.IsType<IOException>(monitor.EventError);

        await monitor.DisposeAsync();
        await monitor.DisposeAsync();
        Assert.Equal(ProcessMonitorMode.Stopped, monitor.Mode);
        Assert.True(clock.Disposed);
        Assert.Equal(1, events.DisposeCount);
    }

    [Fact]
    public void InitialCaptureFailureClosesSubscription()
    {
        var events = new Events();
        var provider = new ProcessStub { CaptureError = new Win32Exception(5) };
        Assert.Throws<Win32Exception>(() => new ProcessMonitor(provider, events));
        Assert.Equal(1, events.DisposeCount);
    }

    private static async Task Until(Func<bool> condition)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (!condition())
            await Task.Delay(5, timeout.Token);
    }

    private sealed class Events : IProcessEventSource, IDisposable
    {
        public bool Unavailable { get; init; }
        public int DisposeCount { get; private set; }
        private Action<ProcessChange>? _change;
        private Action<Exception>? _error;
        public IDisposable Subscribe(Action<ProcessChange> onChange, Action<Exception> onFailure)
        {
            if (Unavailable)
                throw new UnauthorizedAccessException();
            _change = onChange;
            _error = onFailure;
            return this;
        }

        public void Start(ProcessRecord record) =>
            _change!(new(record.Identity.ProcessId, record.Identity.StartTime, record.ParentProcessId));
        public void Exit(ProcessRecord record, DateTimeOffset at) =>
            _change!(new(record.Identity.ProcessId, at, null));
        public void Disconnect() => _error!(new IOException());
        public void Dispose() => DisposeCount++;
    }
}
