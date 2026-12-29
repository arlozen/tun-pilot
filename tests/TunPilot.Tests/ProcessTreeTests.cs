using TunPilot.Core;
using TunPilot.Network;
using Xunit;

namespace TunPilot.Tests;

public sealed class ProcessTreeTests
{
    private static readonly DateTimeOffset Epoch = DateTimeOffset.UnixEpoch;

    [Fact]
    public void ExitRemovesActiveInstanceButPreservesConfirmedAncestry()
    {
        var tree = new ProcessTree();
        var root = new ProcessIdentity(10, Epoch);
        var child = new ProcessIdentity(20, Epoch.AddSeconds(1));
        var grandchild = new ProcessIdentity(30, Epoch.AddSeconds(2));
        tree.Start(root, processPath: "C:/Tools/launcher.exe");
        tree.Start(child, "worker.exe", parent: new ProcessIdentity(10, Epoch));
        var original = tree.Find(root);

        Assert.True(tree.Exit(root));
        Assert.Null(tree.Find(root));
        tree.Start(grandchild, "helper.exe", parent: child);
        Assert.True(tree.Exit(child));

        var snapshot = Assert.IsType<ProcessSnapshot>(tree.Find(grandchild));
        Assert.Equal(child, snapshot.Parent?.Identity);
        Assert.Same(original, snapshot.Parent?.Parent);
        Assert.Equal(@"C:\Tools\launcher.exe", snapshot.Parent?.Parent?.ProcessPath);
    }

    [Fact]
    public void ReusedPidIgnoresStaleStartExitLookupAndParentReference()
    {
        var tree = new ProcessTree();
        var old = new ProcessIdentity(10, Epoch);
        var current = new ProcessIdentity(10, Epoch.AddSeconds(1));
        var child = new ProcessIdentity(20, Epoch.AddSeconds(2));
        tree.Start(old, "old.exe");
        Assert.True(tree.Start(current, "current.exe"));

        Assert.False(tree.Start(old, "stale.exe"));
        Assert.False(tree.Start(current, "duplicate.exe"));
        Assert.False(tree.Exit(old));
        Assert.Null(tree.Find(old));
        Assert.Equal("current.exe", tree.Find(current)?.ProcessName);
        tree.Start(child, "helper.exe", parent: old);
        Assert.Null(Assert.IsType<ProcessSnapshot>(tree.Find(child)).Parent);
    }

    [Fact]
    public void MissingParentIsNotInferredFromALaterEvent()
    {
        var tree = new ProcessTree();
        var parent = new ProcessIdentity(1, Epoch);
        var child = new ProcessIdentity(2, Epoch.AddSeconds(1));
        tree.Start(child, "child.exe", parent: parent);
        tree.Start(parent, "parent.exe");

        Assert.Null(Assert.IsType<ProcessSnapshot>(tree.Find(child)).Parent);
    }

    [Theory]
    [InlineData(1, 1)]
    [InlineData(2, -1)]
    public void CannotAttachSamePidOrAParentYoungerThanChild(int childPid, int offset)
    {
        var tree = new ProcessTree();
        var parent = new ProcessIdentity(1, Epoch);
        var child = new ProcessIdentity(childPid, Epoch.AddSeconds(offset));
        tree.Start(parent, "launcher.exe");
        tree.Start(child, "other.exe", parent: parent);

        Assert.Null(Assert.IsType<ProcessSnapshot>(tree.Find(child)).Parent);
    }

    [Fact]
    public void IdentityRequiresPidAndCreationTime()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProcessIdentity(0, Epoch));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProcessIdentity(1, default));
    }

    [Fact]
    public void ConcurrentStartsKeepTheNewestInstanceForEachPid()
    {
        var tree = new ProcessTree();
        Parallel.For(0, 1000, i =>
        {
            var identity = new ProcessIdentity(i % 10 + 1, Epoch.AddTicks(i));
            tree.Start(identity, $"app{i}.exe");
        });

        for (int i = 990; i < 1000; i++)
        {
            var latest = new ProcessIdentity(i % 10 + 1, Epoch.AddTicks(i));
            Assert.Equal($"app{i}.exe", tree.Find(latest)?.ProcessName);
        }
    }
}
