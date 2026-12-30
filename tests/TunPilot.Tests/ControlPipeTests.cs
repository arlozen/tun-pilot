using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;
using TunPilot.IPC;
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
