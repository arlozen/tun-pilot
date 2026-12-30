using System.Collections.Concurrent;
using System.ComponentModel;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using TunPilot.Network;
using Xunit;

namespace TunPilot.Tests;

public sealed class WintunAdapterTests
{
    [Theory]
    [InlineData("TunPilot Tunnel", OperationalStatus.Down, 0, true)]
    [InlineData("TunPilot Tunnel #2", OperationalStatus.Down, 0, true)]
    [InlineData("TunPilot Tunnel", OperationalStatus.Down, 1, false)]
    [InlineData("TunPilot Tunnel", OperationalStatus.Up, 0, false)]
    [InlineData("Other Tunnel", OperationalStatus.Down, 0, false)]
    public void OnlyDisconnectedUnaddressedTunnelAllowsAnAlternateName(string description,
        OperationalStatus state, int addresses, bool expected) =>
        Assert.Equal(expected, WintunAdapter.IsInactiveTunnel(description, state, addresses));

    [Fact]
    public void CreatingAndOpeningKeepSeparateHandlesAndCloseInOrder()
    {
        var api = new WintunStub();
        var owner = new WintunAdapter("测试网卡", create: true, api);
        Assert.Equal("测试网卡", owner.Name);
        Assert.True(owner.IsOwner);
        Assert.Equal(123ul, owner.Luid);
        Assert.False(owner.IsSessionActive);

        using (var other = new WintunAdapter(owner.Name, create: false, api))
        {
            Assert.False(other.IsOwner);
            Assert.Equal(owner.Luid, other.Luid);
        }

        owner.StartSession();
        Assert.True(owner.IsSessionActive);
        owner.Dispose();
        owner.Dispose();
        owner.StopSession();
        Assert.False(owner.IsSessionActive);
        Assert.Throws<ObjectDisposedException>(() => owner.StartSession());
        Assert.Equal(["check 测试网卡", "create 测试网卡", "luid 1", "open 测试网卡", "luid 2",
            "close 2", "start 1 4194304", "end 3", "close 1"], api.Calls);
    }

    [Fact]
    public async Task DisconnectedRecordDoesNotPreventSuccessfulShutdown()
    {
        var api = new WintunStub { Inactive = true };
        var owner = new WintunAdapter("Test", true, api);
        api.PendingRemovalChecks = 1000;
        await owner.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(4));
        Assert.True(api.PendingRemovalChecks > 0);
        Assert.Single(api.Calls, item => item == "close 1");
    }

    [Fact]
    public async Task AsyncDisposalWaitsForOwnerNameToDisappearAfterClose()
    {
        var api = new WintunStub();
        var owner = new WintunAdapter("Test", true, api);
        await using (var other = new WintunAdapter("Test", false, api)) { }
        api.PendingRemovalChecks = 1;
        await owner.DisposeAsync();
        Assert.Equal(["check Test", "create Test", "luid 1", "open Test", "luid 2",
            "close 2", "close 1", "check Test", "check Test"], api.Calls);
    }

    [Fact]
    public void ExistingInterfaceBlocksCreationWithoutAutomaticallyOpeningIt()
    {
        var api = new WintunStub { NameInUse = true };
        Assert.Throws<InvalidOperationException>(() => new WintunAdapter("Test", true, api));
        Assert.Equal(["check Test"], api.Calls);
    }

    [Fact]
    public void InvalidNamesCannotReachNativeCalls()
    {
        var api = new WintunStub();
        foreach (string? name in new[] { null, "", " ", "Test ", " Test", "a\0b", "a\nb", new string('a', 128) })
        {
            Assert.ThrowsAny<ArgumentException>(() => new WintunAdapter(name!, true, api));
            Assert.ThrowsAny<ArgumentException>(() => new WintunAdapter(name!, false, api));
        }
        Assert.Empty(api.Calls);
        using var adapter = new WintunAdapter(new string('a', 127), true, api);
        Assert.Equal(127, adapter.Name.Length);
    }

    [Theory]
    [InlineData(true, 5)]
    [InlineData(false, 1168)]
    public void NativeFailurePreservesErrorWithoutFallbackOrClosingAnInvalidHandle(bool create, int code)
    {
        var api = new WintunStub { AcquireError = new Win32Exception(code) };
        var error = Assert.Throws<Win32Exception>(() => new WintunAdapter("Test", create, api));
        Assert.Equal(code, error.NativeErrorCode);
        Assert.Equal(create ? ["check Test", "create Test"] : new[] { "open Test" }, api.Calls);
    }

    [Fact]
    public void InitializationFailureReleasesAcquiredHandle()
    {
        var api = new WintunStub { LuidError = new InvalidDataException() };
        Assert.Throws<InvalidDataException>(() => new WintunAdapter("Test", true, api));
        Assert.Equal(["check Test", "create Test", "luid 1", "close 1"], api.Calls);
    }

    [Fact]
    public void SessionCanRestartAfterFailureOrStop()
    {
        var api = new WintunStub { StartError = new Win32Exception(5) };
        using (var adapter = new WintunAdapter("Test", false, api))
        {
            Assert.Throws<Win32Exception>(() => adapter.StartSession());
            Assert.False(adapter.IsSessionActive);
            adapter.StopSession();

            api.StartError = null;
            adapter.StartSession(128 * 1024);
            Assert.Throws<InvalidOperationException>(() => adapter.StartSession());
            adapter.StopSession();
            adapter.StopSession();
            Assert.False(adapter.IsSessionActive);
            adapter.StartSession(64 * 1024 * 1024);
        }
        Assert.Equal(["open Test", "luid 2", "start 2 4194304", "start 2 131072", "end 3",
            "start 2 67108864", "end 3", "close 2"], api.Calls);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(65536)]
    [InlineData(131073)]
    [InlineData(134217728)]
    public void RejectsInvalidRingCapacityBeforeStarting(int capacity)
    {
        var api = new WintunStub();
        using var adapter = new WintunAdapter("Test", true, api);
        Assert.Throws<ArgumentOutOfRangeException>(() => adapter.StartSession(capacity));
        Assert.False(adapter.IsSessionActive);
        Assert.Equal(["check Test", "create Test", "luid 1"], api.Calls);
    }

    [Fact]
    public void ConcurrentStartAndCloseAcquireAndReleaseEachResourceOnlyOnce()
    {
        var api = new WintunStub();
        var adapter = new WintunAdapter("Test", true, api);
        int started = 0;
        Parallel.For(0, 16, _ =>
        {
            try
            {
                adapter.StartSession();
                Interlocked.Increment(ref started);
            }
            catch (InvalidOperationException) { }
        });
        Assert.Equal(1, started);
        Parallel.For(0, 16, i =>
        {
            if (i % 2 == 0)
                adapter.StopSession();
            else
                adapter.Dispose();
        });
        Assert.Equal(["check Test", "create Test", "luid 1", "start 1 4194304", "end 3", "close 1"], api.Calls);
    }

    private static byte[] Datagram() => Convert.FromHexString(
        "4500001F0000000040110000C0000201CB00710AFFFE0035000B0000010203");

    [Fact]
    public void PacketOperationsRequireAnActiveSession()
    {
        var api = new WintunStub();
        var adapter = new WintunAdapter("Test", true, api);
        Assert.Throws<InvalidOperationException>(() => adapter.TryReceivePacket(out _));
        Assert.Throws<InvalidOperationException>(() => adapter.ReceivePacket());
        Assert.Throws<InvalidOperationException>(() => adapter.SendPacket(Datagram()));
        adapter.Dispose();
        Assert.Throws<ObjectDisposedException>(() => adapter.TryReceivePacket(out _));
        Assert.Throws<ObjectDisposedException>(() => adapter.ReceivePacket());
        Assert.Throws<ObjectDisposedException>(() => adapter.SendPacket(Datagram()));
        Assert.Equal(["check Test", "create Test", "luid 1", "close 1"], api.Calls);
    }

    [Fact]
    public void ReceiveCopiesPacketBeforeReleaseAndDoesNotWaitOnAnEmptyQueue()
    {
        var api = new WintunStub();
        using var adapter = new WintunAdapter("Test", true, api);
        adapter.StartSession();
        Assert.False(adapter.TryReceivePacket(out var empty));
        Assert.Null(empty);
        api.Incoming.Enqueue(Datagram());
        Assert.True(adapter.TryReceivePacket(out var bytes));
        Assert.Equal(Datagram(), bytes);
        Assert.True(IpPacket.TryParse(bytes, out var packet));
        Assert.Equal(53, packet.DestinationPort);
        Assert.Equal(["receive 3", "receive 3", "release 3"], api.Calls.Skip(4));
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(65536u)]
    [InlineData(uint.MaxValue)]
    public void InvalidNativeSizeStillReleasesExactlyOnePacket(uint size)
    {
        var api = new WintunStub { ReportedSize = size };
        api.Incoming.Enqueue(Datagram());
        using var adapter = new WintunAdapter("Test", true, api);
        adapter.StartSession();
        Assert.Throws<InvalidDataException>(() => adapter.ReceivePacket());
        Assert.Equal(["receive 3", "release 3"], api.Calls.Skip(4));
    }

    [Fact]
    public void ReceiveAndAllocationFailuresDoNotReleaseOrSubmitInvalidBuffers()
    {
        var api = new WintunStub { ReceiveError = new Win32Exception(38), AllocateError = new Win32Exception(111) };
        using var adapter = new WintunAdapter("Test", true, api);
        adapter.StartSession();
        Assert.Equal(38, Assert.Throws<Win32Exception>(() => adapter.TryReceivePacket(out _)).NativeErrorCode);
        Assert.Equal(111, Assert.Throws<Win32Exception>(() => adapter.SendPacket(Datagram())).NativeErrorCode);
        Assert.Equal(["receive 3", "allocate 3 31"], api.Calls.Skip(4));
    }

    [Fact]
    public void SendRejectsInvalidPacketsBeforeAllocatingAndAcceptsTheMaximumSize()
    {
        var api = new WintunStub();
        using var adapter = new WintunAdapter("Test", true, api);
        adapter.StartSession();
        Assert.Throws<ArgumentNullException>(() => adapter.SendPacket(null!));
        Assert.Throws<ArgumentOutOfRangeException>(() => adapter.SendPacket([]));
        Assert.Throws<ArgumentOutOfRangeException>(() => adapter.SendPacket(new byte[65536]));
        Assert.Throws<ArgumentException>(() => adapter.SendPacket(Datagram()[..^1]));
        byte[] bytes = new byte[65535];
        bytes[0] = 0x45;
        bytes[2] = bytes[3] = 0xff;
        bytes[9] = 253;
        bytes[^1] = 1;
        adapter.SendPacket(bytes);
        bytes[^1] = 2;
        Assert.Equal(1, api.Sent![^1]);
        Assert.Equal(["allocate 3 65535", "send 3"], api.Calls.Skip(4));
    }

    [Fact]
    public async Task WaitingReaderAllowsSendingAndResumesWhenDataArrives()
    {
        var api = new WintunStub();
        using var adapter = new WintunAdapter("Test", true, api);
        adapter.StartSession();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var read = Task.Run(() => adapter.ReceivePacket(timeout.Token));
        var ready = await api.WaitStarted.Task.WaitAsync(timeout.Token);
        adapter.SendPacket(Datagram());
        Assert.Equal(Datagram(), api.Sent);
        api.Incoming.Enqueue(Datagram());
        ready.Set();
        Assert.Equal(Datagram(), await read.WaitAsync(timeout.Token));
        Assert.Equal(["receive 3", "wait 3", "allocate 3 31", "send 3", "receive 3", "release 3"],
            api.Calls.Skip(4));
    }

    [Fact]
    public async Task OneNotificationCanWakeReadersForAnEntireBatch()
    {
        using var empty = new SemaphoreSlim(0);
        var api = new WintunStub { QueueEmpty = () => empty.Release() };
        using var adapter = new WintunAdapter("Test", true, api);
        adapter.StartSession();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var first = Task.Run(() => adapter.ReceivePacket(timeout.Token));
        var second = Task.Run(() => adapter.ReceivePacket(timeout.Token));
        await empty.WaitAsync(timeout.Token);
        await empty.WaitAsync(timeout.Token);
        var ready = await api.WaitStarted.Task.WaitAsync(timeout.Token);
        api.Incoming.Enqueue(Datagram());
        api.Incoming.Enqueue(Datagram());
        ready.Set();
        byte[][] packets = await Task.WhenAll(first, second).WaitAsync(timeout.Token);
        Assert.All(packets, packet => Assert.Equal(Datagram(), packet));
        Assert.Equal(2, api.Calls.Count(call => call == "release 3"));
    }

    [Fact]
    public async Task CancellationLeavesQueuedPacketsAndSessionIntact()
    {
        var api = new WintunStub();
        using var adapter = new WintunAdapter("Test", true, api);
        adapter.StartSession();
        using var stop = new CancellationTokenSource();
        var read = Task.Run(() => adapter.ReceivePacket(stop.Token));
        await api.WaitStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => read.WaitAsync(TimeSpan.FromSeconds(5)));
        api.Incoming.Enqueue(Datagram());
        Assert.Throws<OperationCanceledException>(() => adapter.ReceivePacket(stop.Token));
        Assert.Equal(Datagram(), adapter.ReceivePacket());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ClosingSessionWakesReaderAndNeverTransfersItToANewSession(bool dispose)
    {
        var api = new WintunStub();
        using var adapter = new WintunAdapter("Test", true, api);
        adapter.StartSession();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var read = Task.Run(() => adapter.ReceivePacket(timeout.Token));
        var ready = await api.WaitStarted.Task.WaitAsync(timeout.Token);
        if (dispose)
        {
            adapter.Dispose();
            await Assert.ThrowsAsync<ObjectDisposedException>(() => read.WaitAsync(timeout.Token));
        }
        else
        {
            adapter.StopSession();
            adapter.StartSession();
            api.Incoming.Enqueue(Datagram());
            await Assert.ThrowsAsync<InvalidOperationException>(() => read.WaitAsync(timeout.Token));
            Assert.Equal(Datagram(), adapter.ReceivePacket(timeout.Token));
        }
        Assert.True(ready.SafeWaitHandle.IsClosed);
    }

    internal sealed class WintunStub : IWintunApi
    {
        public List<string> Calls { get; } = [];
        public bool NameInUse { get; init; }
        public int PendingRemovalChecks { get; set; }
        public bool Inactive { get; init; }
        public bool IsInactiveTunnel(string name) => Inactive;
        public Exception? AcquireError { get; init; }
        public Exception? LuidError { get; init; }
        public Exception? StartError { get; set; }
        public Exception? ReceiveError { get; init; }
        public Exception? AllocateError { get; init; }
        public Action? QueueEmpty { get; init; }
        public uint? ReportedSize { get; init; }
        public ConcurrentQueue<byte[]> Incoming { get; } = new();
        public TaskCompletionSource<AutoResetEvent> WaitStarted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        public byte[]? Sent { get; private set; }
        private byte[]? _buffer;

        public bool IsNameInUse(string name)
        {
            Calls.Add($"check {name}");
            if (PendingRemovalChecks > 0)
            {
                PendingRemovalChecks--;
                return true;
            }
            return NameInUse;
        }

        public nint CreateAdapter(string name) => Acquire($"create {name}", 1);
        public nint OpenAdapter(string name) => Acquire($"open {name}", 2);

        private nint Acquire(string call, nint handle)
        {
            Calls.Add(call);
            if (AcquireError is not null)
                throw AcquireError;
            return handle;
        }

        public ulong GetAdapterLuid(nint adapter)
        {
            Calls.Add($"luid {adapter}");
            if (LuidError is not null)
                throw LuidError;
            return 123;
        }

        public nint StartSession(nint adapter, int capacity)
        {
            Calls.Add($"start {adapter} {capacity}");
            if (StartError is not null)
                throw StartError;
            return 3;
        }

        public WaitHandle GetReadWaitEvent(nint session)
        {
            Calls.Add($"wait {session}");
            var ready = new AutoResetEvent(false);
            WaitStarted.SetResult(ready);
            return ready;
        }

        public nint ReceivePacket(nint session, out uint size)
        {
            Calls.Add($"receive {session}");
            if (ReceiveError is not null)
                throw ReceiveError;
            size = 0;
            if (!Incoming.TryDequeue(out var bytes))
            {
                QueueEmpty?.Invoke();
                return 0;
            }
            size = ReportedSize ?? (uint)bytes.Length;
            _buffer = GC.AllocateArray<byte>(bytes.Length, pinned: true);
            bytes.CopyTo(_buffer, 0);
            return Marshal.UnsafeAddrOfPinnedArrayElement(_buffer, 0);
        }

        public void ReleaseReceivePacket(nint session, nint packet)
        {
            Calls.Add($"release {session}");
            Assert.Equal(Marshal.UnsafeAddrOfPinnedArrayElement(_buffer!, 0), packet);
            Array.Clear(_buffer!);
            _buffer = null;
        }

        public nint AllocateSendPacket(nint session, int size)
        {
            Calls.Add($"allocate {session} {size}");
            if (AllocateError is not null)
                throw AllocateError;
            _buffer = GC.AllocateArray<byte>(size, pinned: true);
            return Marshal.UnsafeAddrOfPinnedArrayElement(_buffer, 0);
        }

        public void SendPacket(nint session, nint packet)
        {
            Calls.Add($"send {session}");
            Assert.Equal(Marshal.UnsafeAddrOfPinnedArrayElement(_buffer!, 0), packet);
            Sent = _buffer;
            _buffer = null;
        }

        public void EndSession(nint session) => Calls.Add($"end {session}");
        public void CloseAdapter(nint adapter) => Calls.Add($"close {adapter}");
    }
}
