using System.Text.Json;
using TunPilot.IPC;
using TunPilot.Service;
using Xunit;

namespace TunPilot.Tests;

public sealed class ServiceRuntimeTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("TunPilot-");
    private string Config => Path.Combine(_directory.FullName, "service.json");
    private JsonElement ReadStatus() => JsonSerializer.Deserialize<JsonElement>(File.ReadAllText(Config + ".status.json"));

    [Fact]
    public async Task IdleHostDoesNotTouchDriverAndRotatesLogWithoutWritingEndpoints()
    {
        File.WriteAllText(Config, RuntimeConfigurationTests.Example.Replace("1048576", "4096"));
        await using (var runtime = await ServiceRuntime.OpenAsync(Config))
        {
            Assert.True(ReadStatus().GetProperty("HostRunning").GetBoolean());
            for (int i = 0; i < 45; i++)
                await runtime.ExecuteAsync(RuntimeCommand.Status);
            Assert.Equal("Stopped", ReadStatus().GetProperty("State").GetString());
            Assert.True(File.Exists(Config + ".log.1"));
            Assert.InRange(new FileInfo(Config + ".log").Length, 1, 4096);
            Assert.DoesNotContain("192.0.2.20", File.ReadAllText(Config + ".log"));
        }
        Assert.False(ReadStatus().GetProperty("HostRunning").GetBoolean());
        Assert.False(File.Exists(Config + ".status.json.tmp"));
    }

    [Fact]
    public async Task BriefReaderLockDoesNotRunCommandTwice()
    {
        File.WriteAllText(Config, RuntimeConfigurationTests.Example);
        await using var runtime = await ServiceRuntime.OpenAsync(Config);
        using var reader = File.OpenRead(Config + ".status.json");
        var command = runtime.ExecuteAsync(RuntimeCommand.Stop);
        Assert.False(command.IsCompleted);
        var live = await runtime.HandleAsync(new(ControlProtocol.Version, Guid.NewGuid(), "Status"), default);
        Assert.Equal(2, live.Status!.CommandNumber);
        Assert.Equal("Stop", live.Status.LastCommand);
        Assert.Equal("Open", ReadStatus().GetProperty("LastCommand").GetString());
        reader.Dispose();
        await command;
        var status = ReadStatus();
        Assert.Equal(2, status.GetProperty("CommandNumber").GetInt32());
        Assert.Equal("Stop", status.GetProperty("LastCommand").GetString());
        Assert.Equal(JsonValueKind.Null, status.GetProperty("CommandError").ValueKind);
    }

    [Fact]
    public async Task InvalidReplacementIsRejectedBeforeRestart()
    {
        var controller = new ForwardingController((_, _) => throw new InvalidOperationException());
        var config = RuntimeConfiguration.Parse(RuntimeConfigurationTests.Example);
        await using var runtime = new ServiceRuntime(Config, config.Logging, controller);
        File.WriteAllText(Config, "{}");
        await Assert.ThrowsAsync<JsonException>(() => runtime.ExecuteAsync(RuntimeCommand.Restart));
        Assert.Equal(ForwardingState.Stopped, controller.Status.State);
        Assert.StartsWith("JsonException", ReadStatus().GetProperty("CommandError").GetString());
        File.WriteAllText(Config, RuntimeConfigurationTests.Example);
        await Assert.ThrowsAsync<InvalidOperationException>(() => runtime.ExecuteAsync(RuntimeCommand.Start));
        Assert.Equal("Faulted", ReadStatus().GetProperty("State").GetString());
    }

    public void Dispose() => _directory.Delete(recursive: true);
}
