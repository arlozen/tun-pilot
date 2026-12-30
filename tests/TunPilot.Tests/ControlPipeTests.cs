using System.Buffers.Binary;
using System.IO.Pipes;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using TunPilot.Core;
using TunPilot.IPC;
using TunPilot.Network;
using TunPilot.Service;
using Xunit;

namespace TunPilot.Tests;

public sealed class ControlPipeTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("TunPilot-");
    private readonly string _name = $"TunPilot.Tests.{Guid.NewGuid():N}";
    private string Config => Path.Combine(_directory.FullName, "test.json");
    private ControlClient Client => new(_name);

    private Task<ServiceRuntime> OpenAsync()
    {
        File.WriteAllText(Config, RuntimeConfigurationTests.Example);
        return ServiceRuntime.OpenAsync(Config, _name);
    }

    [Fact]
    public async Task PolicyUsesRedactedFileWhileStoppedAndOldCommandsKeepOriginalShape()
    {
        await using var runtime = await OpenAsync();
        var file = RuntimeConfigurationTests.Example
            .Replace("\"outbounds\"", "\"dns\":{\"mode\":\"ProxyTcp\",\"server\":\"192.0.2.53\"},\"outbounds\"")
            .Replace("\"port\": 1080", "\"port\": 1080,\"capabilities\":" + ProxyCapabilityTests.Tcp4);
        File.WriteAllText(Config, file);
        var old = await Client.SendAsync(ControlCommand.Diagnostics);
        Assert.DoesNotContain("\"Network\"", JsonSerializer.Serialize(old));
        var response = await Client.SendAsync(ControlCommand.NetworkDiagnostics);
        var report = response.Network!;
        Assert.Equal("File", report.Source);
        Assert.Equal("ProxyTcp", report.DnsPolicy);
        Assert.Equal(new ProtocolFlags(true, false, false, false), Assert.Single(report.Proxies).Declared);
        Assert.Equal("Unknown", report.Proxies[0].State);
        Assert.DoesNotContain("192.0.2.", JsonSerializer.Serialize(response));
        Assert.DoesNotContain("DEFAULT", JsonSerializer.Serialize(response));
        Assert.Equal("NotRunning", (await Client.SendAsync(ControlCommand.ProxyTest)).Error);
        Assert.Equal("NotRunning", (await Client.SendAsync(ControlCommand.DnsTest)).Error);
        File.WriteAllText(Config, "{}");
        Assert.NotNull((await Client.SendAsync(ControlCommand.Policy)).Error);
        Assert.Equal(old.Status!.CommandNumber, (await Client.SendAsync(ControlCommand.Status)).Status!.CommandNumber);
    }

    [Fact]
    public async Task DiagnosticsAreBoundedAndDoNotChangeStateOrExposeConfiguration()
    {
        await using var runtime = await OpenAsync();
        for (int i = 0; i < 35; i++)
            await runtime.ExecuteAsync(RuntimeCommand.Stop);
        var valid = await Client.SendAsync(ControlCommand.Validate);
        Assert.Null(valid.Error);
        Assert.Equal("Start", valid.Configuration!.ApplyWith);
        Assert.Equal("Trusted", valid.Configuration.DnsMode);
        Assert.Equal(2, valid.Configuration.Routes);
        File.WriteAllText(Config, RuntimeConfigurationTests.Example.Replace("1080", "0"));
        var invalid = await Client.SendAsync(ControlCommand.Validate);
        Assert.Equal("JsonException", invalid.Error);
        Assert.Equal("routing", invalid.Configuration!.Field);
        var report = await Client.SendAsync(ControlCommand.Diagnostics);
        Assert.Null(report.Error);
        Assert.Equal(invalid.Configuration, report.Configuration);
        Assert.Equal(36, report.Status!.CommandNumber);
        Assert.Null(report.Monitor);
        Assert.Empty(report.Routes!);
        Assert.Equal(32, report.Events!.Length);
        Assert.Equal(report.Events, (await Client.SendAsync(ControlCommand.Logs)).Events);
        Assert.Null((await Client.SendAsync(ControlCommand.Routes)).Events);
        string json = JsonSerializer.Serialize(report);
        Assert.DoesNotContain("192.0.2.20", json);
        Assert.DoesNotContain("blocked.example.com", json);
        Assert.DoesNotContain(_directory.Name, json);
        File.Delete(Config);
        Assert.Equal("FileNotFoundException", (await Client.SendAsync(ControlCommand.Validate)).Error);
    }

    [Fact]
    public async Task DiagnosticsStillWorkWhenStatusCannotBeWritten()
    {
        await using var runtime = await OpenAsync();
        using (File.OpenRead(Config + ".status.json"))
        {
            var result = await Client.SendAsync(ControlCommand.Stop);
            Assert.NotNull(result.Error);
            var diagnostics = await Client.SendAsync(ControlCommand.Diagnostics);
            Assert.Equal(result.Error, diagnostics.PublishError);
            Assert.Equal("Stop", diagnostics.Events![^1].Action);
            Assert.Equal(2, diagnostics.Status!.CommandNumber);
        }
        Assert.Null((await Client.SendAsync(ControlCommand.Stop)).Error);
        Assert.Null((await Client.SendAsync(ControlCommand.Status)).PublishError);
    }

    [Fact]
    public void RouteHistoryReportsOnlyTheFinalDecisionFromTheOriginalSnapshot()
    {
        var history = new RouteHistory();
        var config = RuntimeConfiguration.Parse(RuntimeConfigurationTests.Example);
        var metadata = new ConnectionMetadata(ProtocolType.Tcp, 443, domain: "private.example", processPath: @"C:\Secret\App.exe");
        var plan = history.Plan(config.Engine, metadata, ConnectionOwnerStatus.Resolved);
        Assert.Empty(history.Read());
        config.Engine.ReloadJson(config.RoutingJson.Replace("blocked.example.com", "another.example"));
        Assert.Equal(Outbound.Reject, plan.Select("blocked.example.com"));
        var hit = Assert.Single(history.Read());
        Assert.Equal("Sniffed", hit.DomainSource);
        Assert.Equal("DOMAIN", hit.RuleType);
        Assert.Equal("REJECT", hit.Outbound);
        Assert.Equal(0, hit.RuleIndex);
        for (int i = 0; i < 32; i++)
            history.Plan(config.Engine, metadata, ConnectionOwnerStatus.Resolved).Select(null);
        var routes = history.Read();
        Assert.Equal(32, routes.Length);
        Assert.All(routes, route =>
        {
            Assert.Equal("Dns", route.DomainSource);
            Assert.Equal("SOCKS5", route.Outbound);
            Assert.Equal(1, route.RuleIndex);
        });
        string json = JsonSerializer.Serialize(routes);
        foreach (string sensitive in new[] { "Secret", "App.exe", "example", "DEFAULT", "192.0.2.20" })
            Assert.DoesNotContain(sensitive, json);
    }

    [Fact]
    public async Task ConcurrentCommandsHaveIndividualResponsesAndReadsPreserveFailure()
    {
        await using var runtime = await OpenAsync();
        var responses = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Client.SendAsync(ControlCommand.Stop)));
        Assert.All(responses, response => Assert.Null(response.Error));
        Assert.Equal(Enumerable.Range(2, 20).Select(i => (long)i),
            responses.Select(response => response.Status!.CommandNumber).Order());
        File.WriteAllText(Config, """{"secret":1}""");
        var failed = await Client.SendAsync(ControlCommand.Restart);
        Assert.Equal("JsonException", failed.Error);
        var status = await Client.SendAsync(ControlCommand.Status);
        Assert.Null(status.Error);
        Assert.Equal("Restart", status.Status!.LastCommand);
        Assert.Equal(failed.Error, status.Status.CommandError);
        Assert.Equal(22, status.Status.CommandNumber);
        Assert.Equal("Stopped", status.Status.State);
        Assert.DoesNotContain("secret", File.ReadAllText(Config + ".log"));
    }

    [Fact]
    public async Task StopCanInterruptStartWhileStatusRemainsReadable()
    {
        File.WriteAllText(Config, RuntimeConfigurationTests.Example);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var controller = new ForwardingController(async (_, token) =>
        {
            entered.SetResult();
            await Task.Delay(Timeout.Infinite, token);
            throw new InvalidOperationException();
        });
        await using var runtime = new ServiceRuntime(Config, new(), controller);
        await using var server = new ControlServer(runtime, _name);
        var pending = Client.SendAsync(ControlCommand.Start);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal("Starting", (await Client.SendAsync(ControlCommand.Status)).Status!.State);
        var stopped = await Client.SendAsync(ControlCommand.Stop);
        Assert.NotNull((await pending).Error);
        Assert.Equal("Stopped", stopped.Status!.State);
        Assert.Null(stopped.Error);
        Assert.Equal(2, stopped.Status.CommandNumber);
    }

    [Theory]
    [InlineData(2, "Stop", "UnsupportedVersion")]
    [InlineData(1, "129", "UnknownCommand")]
    [InlineData(1, "Start, Stop", "UnknownCommand")]
    [InlineData(1, "Exit", "UnknownCommand")]
    public async Task RejectsInvalidCommandsWithoutExecuting(int version, string command, string error)
    {
        await using var runtime = await OpenAsync();
        using var connection = await ConnectAsync();
        var request = new ControlRequest(version, Guid.NewGuid(), command);
        await ControlProtocol.WriteAsync(connection, request, default);
        var response = await ControlProtocol.ReadResponseAsync(connection, default);
        Assert.Equal(request.RequestId, response.RequestId);
        Assert.Equal(error, response.Error);
        Assert.Equal(1, (await Client.SendAsync(ControlCommand.Status)).Status!.CommandNumber);
    }

    [Fact]
    public async Task InvalidAndAbandonedFramesDoNotExhaustWorkersOrDelayShutdown()
    {
        var runtime = await OpenAsync();
        using var idle = await ConnectAsync();
        try
        {
            for (int i = 0; i < 20; i++)
            {
                using var partial = await ConnectAsync();
                await partial.WriteAsync(new byte[] { 1 });
            }
            foreach (int size in new[] { -1, 0, 1025, int.MaxValue })
            {
                using var connection = await ConnectAsync();
                await connection.WriteAsync(BitConverter.GetBytes(size));
                var reply = await ControlProtocol.ReadResponseAsync(connection, default);
                Assert.Equal("InvalidRequest", reply.Error);
            }
            Assert.Equal("Stopped", (await Client.SendAsync(ControlCommand.Status)).Status!.State);
        }
        finally { await runtime.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2)); }
    }

    [Theory]
    [InlineData("null")]
    [InlineData("""{"Version":1,"Command":"Stop"}""")]
    [InlineData("""{"Version":1,"RequestId":"00000000-0000-0000-0000-000000000001","Command":"Stop","Path":"file"}""")]
    [InlineData("""{"Version":1,"RequestId":"00000000-0000-0000-0000-000000000001","Command":"Status","Command":"Stop"}""")]
    public async Task InvalidJsonIsNotAccepted(string json)
    {
        using var stream = new MemoryStream();
        var data = Encoding.UTF8.GetBytes(json);
        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, data.Length);
        stream.Write(header);
        stream.Write(data);
        stream.Position = 0;
        await Assert.ThrowsAsync<InvalidDataException>(() => ControlProtocol.ReadRequestAsync(stream, default));
    }

    [Fact]
    public async Task ClientRejectsMismatchedResponseAndCanCancelRead()
    {
        using var pipe = new NamedPipeServerStream(_name, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var first = Client.SendAsync(ControlCommand.Status);
        await pipe.WaitForConnectionAsync();
        await ControlProtocol.ReadRequestAsync(pipe, default);
        await ControlProtocol.WriteAsync(pipe, new ControlResponse(1, Guid.NewGuid(), "Error", null), default);
        await Assert.ThrowsAsync<InvalidDataException>(() => first);
        pipe.Disconnect();
        using var cancel = new CancellationTokenSource();
        var second = Client.SendAsync(ControlCommand.Status, cancel.Token);
        await pipe.WaitForConnectionAsync();
        await ControlProtocol.ReadRequestAsync(pipe, default);
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => second);
    }

    private async Task<NamedPipeClientStream> ConnectAsync()
    {
        var pipe = new NamedPipeClientStream(".", _name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(3000);
        return pipe;
    }

    public void Dispose() => _directory.Delete(recursive: true);
}
