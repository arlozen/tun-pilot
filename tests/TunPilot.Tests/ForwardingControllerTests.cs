using System.Net.Sockets;
using TunPilot.Core;
using TunPilot.IPC;
using TunPilot.Network;
using TunPilot.Proxy;
using TunPilot.Service;
using Xunit;
using static TunPilot.Tests.RuntimeConfigurationTests;

namespace TunPilot.Tests;

public sealed class ForwardingControllerTests
{
    private sealed class Session : IForwardingSession
    {
        public TaskCompletionSource End { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task Completion => End.Task;
        public string AdapterName => "Session-Adapter";
        public TunPilot.Dns.DnsAssociationCache Dns { get; } = new();
        public TunForwarder Forwarder { get; } = new((_, _) => ValueTask.FromResult(Outbound.Reject), new OutboundConnector());
        public int Closed { get; private set; }

        public ValueTask DisposeAsync()
        {
            Closed++;
            End.TrySetResult();
            return new(End.Task);
        }
    }

    private static RuntimeConfiguration Config => RuntimeConfiguration.Parse(Example);

    [Theory]
    [InlineData("blocked.example.com", "other.example", "Reload")]
    [InlineData("TunPilot-Lab", "NewAdapter", "Restart")]
    [InlineData("1048576", "8192", "RestartHost")]
    public async Task ValidationChecksTheActiveSessionWithoutChangingIt(string before, string after, string action)
    {
        var directory = Directory.CreateTempSubdirectory("TunPilot-");
        try
        {
            var path = Path.Combine(directory.FullName, "config.json");
            var controller = new ForwardingController((_, _) => Task.FromResult<IForwardingSession>(new Session()));
            await using var runtime = new ServiceRuntime(path, Config.Logging, controller);
            await controller.StartAsync(Config);
            File.WriteAllText(path, Example.Replace(before, after));
            var report = await runtime.HandleAsync(new(ControlProtocol.Version, Guid.NewGuid(), "Validate"), default);
            Assert.Equal(action, report.Configuration!.ApplyWith);
            Assert.Equal("Running", report.Status!.State);
            Assert.Equal(1, report.Status.Revision);
            Assert.Equal(0, report.Status.CommandNumber);
        }
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public async Task DuplicateCommandsAndRestartKeepOnlyOneOwner()
    {
        List<Session> sessions = [];
        await using var controller = new ForwardingController(async (_, _) =>
        {
            Assert.All(sessions, previous => Assert.Equal(1, previous.Closed));
            await Task.Yield();
            var session = new Session();
            sessions.Add(session);
            return session;
        });
        await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => controller.StartAsync(Config)));
        Assert.Single(sessions);
        await controller.StartAsync(Config, restart: true);
        Assert.Equal(2, sessions.Count);
        Assert.Equal("Session-Adapter", controller.Status.Adapter);
        Assert.Equal(ForwardingState.Running, controller.Status.State);
        Assert.Equal(2, controller.Status.Revision);
        Assert.Equal(0, sessions[1].Closed);
        await Task.WhenAll(controller.StopAsync(), controller.StopAsync());
        Assert.All(sessions, s => Assert.Equal(1, s.Closed));
        Assert.Equal(ForwardingState.Stopped, controller.Status.State);
        await controller.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => controller.StartAsync(Config));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task StopInterruptsStartAndReleasesLateSession(bool returnsAfterCancel)
    {
        var session = new Session();
        await using var controller = new ForwardingController(async (_, token) =>
        {
            try { await Task.Delay(Timeout.Infinite, token); }
            catch (OperationCanceledException) when (returnsAfterCancel) { }
            return session;
        });
        var starting = controller.StartAsync(Config);
        Assert.Equal(ForwardingState.Starting, controller.Status.State);
        await controller.StopAsync().WaitAsync(TimeSpan.FromSeconds(3));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => starting);
        Assert.Equal(returnsAfterCancel ? 1 : 0, session.Closed);
        Assert.Equal(ForwardingState.Stopped, controller.Status.State);
    }

    [Fact]
    public async Task StartupFailureCanBeRetried()
    {
        int attempts = 0;
        await using var controller = new ForwardingController((_, _) =>
            ++attempts == 1 ? throw new IOException() : Task.FromResult<IForwardingSession>(new Session()));
        await Assert.ThrowsAsync<IOException>(() => controller.StartAsync(Config));
        Assert.Equal(ForwardingState.Faulted, controller.Status.State);
        Assert.Equal(0, controller.Status.Revision);
        await controller.StartAsync(Config);
        Assert.Null(controller.Status.Error);
        Assert.Equal(ForwardingState.Running, controller.Status.State);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SpontaneousCompletionReleasesOwnerAndReportsFailure(bool fault)
    {
        var session = new Session();
        await using var controller = new ForwardingController((_, _) => Task.FromResult<IForwardingSession>(session));
        await controller.StartAsync(Config);
        if (fault) session.End.SetException(new IOException("read"));
        else session.End.SetResult();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        while (controller.Status.State != ForwardingState.Faulted)
            await Task.Delay(5, deadline.Token);
        Assert.IsType<IOException>(controller.Status.Error);
        Assert.Equal(1, session.Closed);
    }

    [Fact]
    public async Task ReloadRetainsExistingPlansAndRejectsUnresolvedUpstreams()
    {
        var session = new Session();
        var config = RuntimeConfiguration.Parse(Example.Replace("192.0.2.20", "old.example"));
        await using var controller = new ForwardingController((_, _) => Task.FromResult<IForwardingSession>(session));
        var key = new ConnectionMetadata(ProtocolType.Tcp, 443, domain: "blocked.example.com");
        await controller.StartAsync(config);
        var plan = config.Engine.Plan(key);
        await controller.ReloadAsync(RuntimeConfiguration.Parse(Example.Replace("blocked.example.com", "other.example")));
        Assert.Equal(Outbound.Reject, plan.ByDomain!(key.Domain!));
        Assert.Equal("DEFAULT", config.Engine.Route(key).Outbound.Name);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            controller.ReloadAsync(RuntimeConfiguration.Parse(Example.Replace("192.0.2.20", "new.example"))));
        Assert.Equal("DEFAULT", config.Engine.Route(key).Outbound.Name);
        Assert.Equal(2, controller.Status.Revision);
        await controller.ReloadAsync(RuntimeConfiguration.Parse(Example.Replace("192.0.2.20", "old.example")));
        Assert.Equal(Outbound.Reject, config.Engine.Route(key).Outbound);
        Assert.Equal(0, session.Closed);
    }
}
