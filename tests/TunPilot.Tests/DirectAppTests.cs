using System.Net.Sockets;
using System.Text.Json;
using TunPilot.Core;
using TunPilot.Network;
using TunPilot.Routing;
using Xunit;

namespace TunPilot.Tests;

public sealed class DirectAppTests
{
    private const string Launcher = """{"type":"PROCESS-NAME","value":"launcher.exe"}""";
    private static readonly ProcessIdentity Root = new(100, DateTimeOffset.UnixEpoch);
    private static readonly ProcessIdentity Child = new(200, Root.StartTime.AddSeconds(1));
    private static readonly ProcessIdentity Grandchild = new(300, Root.StartTime.AddSeconds(2));

    [Fact]
    public void ExampleDistinguishesTheSameExecutableLaunchedWithAndWithoutParent()
    {
        var engine = RoutingEngine.FromFile(Path.Combine(AppContext.BaseDirectory, "examples", "routing.json"));
        var tree = new ProcessTree();
        tree.Start(Root, processPath: "c:/TOOLS/Launcher.exe");
        tree.Start(Child, "worker.exe", parent: Root);
        tree.Start(Grandchild, "worker.exe");
        tree.Exit(Root);

        var decision = engine.Route(Request(tree.Find(Child)));
        Assert.Same(Outbound.Direct, decision.Outbound);
        Assert.Equal(RoutingDecisionSource.InheritedDirectApp, decision.Source);
        Assert.Equal(1, decision.AncestorDepth);
        Assert.Equal(0, decision.RuleIndex);
        Assert.Equal("PROCESS-PATH", decision.RuleType);
        Assert.Equal(@"C:\Tools\launcher.exe", decision.RuleValue);
        Assert.Contains("launcher.exe", decision.Reason);

        var standalone = engine.Route(Request(tree.Find(Grandchild)));
        Assert.Equal(RoutingDecisionSource.Rule, standalone.Source);
        Assert.Equal("MATCH", standalone.RuleType);
        Assert.Equal("DEFAULT", standalone.Outbound.Name);
    }

    [Fact]
    public void ExampleStandaloneAppDoesNotPassItsPermissionToChildren()
    {
        var engine = RoutingEngine.FromFile(Path.Combine(AppContext.BaseDirectory, "examples", "routing.json"));
        var tree = new ProcessTree();
        tree.Start(Root, "standalone.exe");
        tree.Start(Child, "viewer.exe", parent: Root);

        var owner = engine.Route(Request(tree.Find(Root)));
        Assert.Equal(RoutingDecisionSource.DirectApp, owner.Source);
        Assert.Same(Outbound.Direct, owner.Outbound);
        var child = engine.Route(Request(tree.Find(Child)));
        Assert.Equal(RoutingDecisionSource.Rule, child.Source);
        Assert.Equal("PROCESS-NAME", child.RuleType);
        Assert.Equal("LAB", child.Outbound.Name);
    }

    [Theory]
    [InlineData(null, "c:/TOOLS/Launcher.exe", 1)]
    [InlineData(null, @"D:\Tools\launcher.exe", null)]
    [InlineData("launcher.exe", null, null)]
    [InlineData("VIEWER.EXE", null, 0)]
    [InlineData(null, @"D:\Apps\viewer.exe", 0)]
    [InlineData("otherviewer.exe", null, null)]
    [InlineData(null, "//Server/Share/App.exe", 2)]
    [InlineData(null, null, null)]
    public void OnlyMatchingNamesAndFullPathsOverrideOrdinaryRules(string? name, string? path, int? index)
    {
        var engine = RoutingEngine.FromJson(Config("""
            {"type":"process-name","value":"viewer.exe"},
            {"type":"PROCESS-PATH","value":"C:/Tools/launcher.exe"},
            {"type":"PROCESS-PATH","value":"\\\\server\\share\\app.exe"}
            """));
        var request = new ConnectionMetadata(ProtocolType.Udp, 53,
            domain: "blocked.example", processName: name, processPath: path);

        var decision = engine.Route(request);
        Assert.Equal(0, decision.AncestorDepth);
        if (index is null)
        {
            Assert.Equal(RoutingDecisionSource.Rule, decision.Source);
            Assert.Same(Outbound.Reject, decision.Outbound);
        }
        else
        {
            Assert.Equal(RoutingDecisionSource.DirectApp, decision.Source);
            Assert.Equal(index, decision.RuleIndex);
            Assert.Same(Outbound.Direct, decision.Outbound);
        }
    }

    [Fact]
    public void EmptyListAndUnknownOwnerUseOrdinaryRouting()
    {
        var engine = RoutingEngine.FromJson(Config(""));
        Assert.Equal("Default", engine.Route(Request(new ProcessSnapshot(Root, "launcher.exe"))).Outbound.Name);

        engine.ReloadJson(Config(Launcher));
        Assert.Equal("Default", engine.Route(Request(null)).Outbound.Name);
        Assert.Equal("Default", engine.Route(Request(new ProcessSnapshot(Child))).Outbound.Name);
    }

    [Fact]
    public void DescendantsFollowByDefaultAcrossParentExitAndPidReuse()
    {
        var engine = RoutingEngine.FromJson(Config(Launcher));
        var tree = new ProcessTree();
        tree.Start(Root, "Launcher.EXE");
        tree.Start(Child, "worker.exe", parent: Root);
        tree.Exit(Root);
        var reused = new ProcessIdentity(Root.ProcessId, Child.StartTime);
        tree.Start(reused, "other.exe");
        tree.Start(Grandchild, "helper.exe", parent: Child);
        tree.Exit(Child);

        var decision = engine.Route(Request(tree.Find(Grandchild), "blocked.example"));
        Assert.Same(Outbound.Direct, decision.Outbound);
        Assert.Equal(RoutingDecisionSource.InheritedDirectApp, decision.Source);
        Assert.Equal(2, decision.AncestorDepth);
        Assert.Equal("launcher.exe", decision.RuleValue);
        Assert.Contains("launcher.exe", decision.Reason);
        Assert.Equal("Default", engine.Route(Request(tree.Find(reused))).Outbound.Name);
        Assert.Equal("Default", engine.Route(Request(tree.Find(Root))).Outbound.Name);
    }

    [Fact]
    public void CannotInheritFromAnUnconfirmedInstanceWithTheSamePid()
    {
        var engine = RoutingEngine.FromJson(Config(Launcher));
        var tree = new ProcessTree();
        tree.Start(Root, "launcher.exe");
        var differentInstance = new ProcessIdentity(Root.ProcessId, Root.StartTime.AddTicks(1));
        tree.Start(Child, "worker.exe", parent: differentInstance);

        Assert.Equal("Default", engine.Route(Request(tree.Find(Child))).Outbound.Name);
    }

    [Fact]
    public void PathSettingTakesPrecedenceOverNameForTheSameApp()
    {
        var engine = RoutingEngine.FromJson(Config("""
            {"type":"PROCESS-NAME","value":"launcher.exe"},
            {"type":"PROCESS-PATH","value":"C:/Apps/launcher.exe","includeDescendants":false}
            """));
        var root = new ProcessSnapshot(Root, processPath: @"C:\Apps\Launcher.exe");
        var child = new ProcessSnapshot(Child, "worker.exe", parent: root);
        var decision = engine.Route(Request(root));
        Assert.Same(Outbound.Direct, decision.Outbound);
        Assert.Equal(1, decision.RuleIndex);
        Assert.Equal("Default", engine.Route(Request(child)).Outbound.Name);
    }

    [Fact]
    public void SelfWinsThenNearestEligibleAncestor()
    {
        var engine = RoutingEngine.FromJson(Config("""
            {"type":"PROCESS-NAME","value":"launcher.exe"},
            {"type":"PROCESS-NAME","value":"worker.exe"}
            """));
        var root = new ProcessSnapshot(Root, "launcher.exe");
        var child = new ProcessSnapshot(Child, "worker.exe", parent: root);
        var grandchild = new ProcessSnapshot(Grandchild, "helper.exe", parent: child);

        var self = engine.Route(Request(child));
        Assert.Equal(RoutingDecisionSource.DirectApp, self.Source);
        Assert.Equal("worker.exe", self.RuleValue);
        var inherited = engine.Route(Request(grandchild));
        Assert.Equal(RoutingDecisionSource.InheritedDirectApp, inherited.Source);
        Assert.Equal("worker.exe", inherited.RuleValue);
        Assert.Equal(1, inherited.AncestorDepth);
    }

    [Fact]
    public void ReloadReevaluatesExistingAncestryForNewDecisionsOnly()
    {
        var engine = RoutingEngine.FromJson(Config(Launcher));
        var root = new ProcessSnapshot(Root, "launcher.exe");
        var child = new ProcessSnapshot(Child, "worker.exe", parent: root);
        var request = Request(child);
        var original = engine.Route(request);
        Assert.Same(Outbound.Direct, original.Outbound);

        engine.ReloadJson(Config("""{"type":"PROCESS-NAME","value":"launcher.exe","includeDescendants":false}"""));
        Assert.Same(Outbound.Direct, engine.Route(Request(root)).Outbound);
        Assert.Equal("Default", engine.Route(request).Outbound.Name);

        engine.ReloadJson(Config("""{"type":"PROCESS-NAME","value":"launcher.exe","enabled":false}"""));
        Assert.Equal("Default", engine.Route(Request(root)).Outbound.Name);
        Assert.Equal("Default", engine.Route(request).Outbound.Name);

        engine.ReloadJson(Config(Launcher));
        Assert.Equal(original, engine.Route(request));
        engine.ReloadJson(Config(""));
        Assert.Equal("Default", engine.Route(request).Outbound.Name);
        Assert.Same(Outbound.Direct, original.Outbound);
    }

    [Fact]
    public void FailedReloadKeepsWhitelistAndDefaultProxyTogether()
    {
        var engine = RoutingEngine.FromJson(Config(Launcher));
        var root = new ProcessSnapshot(Root, "launcher.exe");
        var child = Request(new ProcessSnapshot(Child, "worker.exe", parent: root));
        var direct = engine.Route(child);
        var proxy = engine.Route(Request(null));

        var invalidApp = Config("""{"type":"DOMAIN","value":"example.org"}""", "other.example");
        Assert.Throws<JsonException>(() => engine.ReloadJson(invalidApp));
        Assert.Throws<JsonException>(() => engine.ReloadJson(Config("", "other.example", fallback: "DIRECT")));
        Assert.Equal(direct, engine.Route(child));
        Assert.Equal(proxy, engine.Route(Request(null)));
    }

    [Fact]
    public void ConcurrentReloadCannotMixNewWhitelistWithOldProxy()
    {
        var first = Config(Launcher, "first.example");
        var second = Config("", "second.example");
        var engine = RoutingEngine.FromJson(first);
        var root = new ProcessSnapshot(Root, "launcher.exe");
        var child = Request(new ProcessSnapshot(Child, "worker.exe", parent: root));
        var direct = engine.Route(child);
        var proxy = RoutingEngine.FromJson(second).Route(child);
        Assert.Equal(RoutingDecisionSource.InheritedDirectApp, direct.Source);
        Assert.Equal(new Outbound.Socks5("Default", "second.example", 1080), proxy.Outbound);

        var expected = new[] { direct, proxy };
        Parallel.For(0, 1000, i =>
        {
            if (i % 4 == 0)
                engine.ReloadJson(i % 8 == 0 ? first : second);
            Assert.Contains(engine.Route(child), expected);
        });
    }

    private static ConnectionMetadata Request(ProcessSnapshot? process, string domain = "other.example") =>
        new(ProtocolType.Tcp, 80, domain: domain, process: process);

    private static string Config(string apps, string host = "proxy.example", string fallback = "Default") => $$"""
        {
          "outbounds": [{ "name": "Default", "type": "socks5", "host": "{{host}}", "port": 1080 }],
          "directApps": [{{apps}}],
          "rules": [
            { "type": "DOMAIN", "value": "blocked.example", "outbound": "REJECT" },
            { "type": "MATCH", "outbound": "{{fallback}}" }
          ]
        }
        """;
}
