using System.ComponentModel;
using TunPilot.Network;
using Xunit;

namespace TunPilot.Tests;

public sealed class WintunAdapterTests
{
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

    private sealed class WintunStub : IWintunApi
    {
        public List<string> Calls { get; } = [];
        public bool NameInUse { get; init; }
        public Exception? AcquireError { get; init; }
        public Exception? LuidError { get; init; }
        public Exception? StartError { get; set; }

        public bool IsNameInUse(string name)
        {
            Calls.Add($"check {name}");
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

        public void EndSession(nint session) => Calls.Add($"end {session}");
        public void CloseAdapter(nint adapter) => Calls.Add($"close {adapter}");
    }
}
