using System.Text.Json;
using TunPilot.IPC;
using TunPilot.Service;
using Xunit;
using ClientProgram = TunPilot.Cli.Program;

namespace TunPilot.Tests;

public sealed class CliTests
{
    [Theory]
    [InlineData("start", ControlCommand.Start)]
    [InlineData("stop", ControlCommand.Stop)]
    [InlineData("RESTART", ControlCommand.Restart)]
    [InlineData("reload", ControlCommand.Reload)]
    [InlineData("status", ControlCommand.Status)]
    [InlineData("validate", ControlCommand.Validate)]
    [InlineData("diagnostics", ControlCommand.NetworkDiagnostics)]
    [InlineData("policy", ControlCommand.Policy)]
    [InlineData("proxy list", ControlCommand.ProxyStatus)]
    [InlineData("proxy status", ControlCommand.ProxyStatus)]
    [InlineData("PROXY TEST", ControlCommand.ProxyTest)]
    [InlineData("dns status", ControlCommand.DnsStatus)]
    [InlineData("dns test", ControlCommand.DnsTest)]
    [InlineData("logs", ControlCommand.Logs)]
    [InlineData("routes", ControlCommand.Routes)]
    public async Task ReturnsServiceErrorsWithoutRetrying(string input, ControlCommand expected)
    {
        var output = new StringWriter();
        var errors = new StringWriter();
        var id = Guid.NewGuid();
        List<ControlCommand> sent = [];
        var code = await ClientProgram.RunAsync([.. input.Split(' '), "--json"], (command, _) =>
        {
            sent.Add(command);
            return Task.FromResult(new ControlResponse(1, id, "Failed", null));
        }, output, errors, default);
        Assert.Equal(1, code);
        Assert.Equal(expected, Assert.Single(sent));
        Assert.Empty(errors.ToString());
        var reply = JsonSerializer.Deserialize<ControlResponse>(output.ToString());
        Assert.Equal(id, reply!.RequestId);
        Assert.Equal("Failed", reply.Error);
    }

    [Theory]
    [InlineData("start --watch", 2)]
    [InlineData("stop extra --json", 2)]
    [InlineData("", 2)]
    [InlineData("start,stop", 2)]
    [InlineData("1", 2)]
    [InlineData("-1", 2)]
    [InlineData("proxytest", 2)]
    [InlineData("dns test extra", 2)]
    [InlineData("proxy test --json --json", 2)]
    [InlineData("--help", 0)]
    public async Task HelpAndInvalidUsageNeverSend(string input, int expected)
    {
        var text = new StringWriter();
        var code = await ClientProgram.RunAsync(input.Split(' ', StringSplitOptions.RemoveEmptyEntries),
            (_, _) => throw new InvalidOperationException(), text, text, default);
        Assert.Equal(expected, code);
        Assert.Contains(input.Contains("--json") ? "InvalidArguments" : "TunPilot.Cli", text.ToString());
    }

    [Theory]
    [InlineData(3, "Timeout")]
    [InlineData(4, "AccessDenied")]
    [InlineData(5, "InvalidResponse")]
    public async Task ClientFailuresUseStableCodes(int expected, string reason)
    {
        var output = new StringWriter();
        var code = await ClientProgram.RunAsync(["status", "--json"], (_, _) => expected switch
        {
            3 => throw new TimeoutException(),
            4 => throw new UnauthorizedAccessException(),
            _ => throw new InvalidDataException()
        }, output, TextWriter.Null, default);
        Assert.Equal(expected, code);
        Assert.Equal(reason, JsonSerializer.Deserialize<JsonElement>(output.ToString()).GetProperty("Error").GetString());
    }

    [Fact]
    public async Task ReadsActualDiagnosticsAndWatchCanStopAfterOneSample()
    {
        var dir = Directory.CreateTempSubdirectory("TunPilot-");
        try
        {
            var path = Path.Combine(dir.FullName, "config.json");
            File.WriteAllText(path, RuntimeConfigurationTests.Example);
            var name = "TunPilot.Tests." + Guid.NewGuid().ToString("N");
            await using var runtime = await ServiceRuntime.OpenAsync(path, name);
            var client = new ControlClient(name);
            var output = new StringWriter();
            var errors = new StringWriter();
            Assert.Equal(0, await ClientProgram.RunAsync(["diagnostics"], client.SendAsync, output, errors, default));
            Assert.Contains("Stopped", output.ToString());
            Assert.Contains("文件配置有效", output.ToString());
            Assert.Contains("DNS Observe", output.ToString());
            Assert.Contains("outbounds[0] Unknown", output.ToString());
            Assert.Contains("近期分流（0）", output.ToString());
            using var stop = new CancellationTokenSource();
            var json = new StringWriter();
            Assert.Equal(0, await ClientProgram.RunAsync(["watch", "--json"], async (command, ct) =>
            {
                Assert.Equal(ControlCommand.Status, command);
                var result = await client.SendAsync(command, ct);
                stop.Cancel();
                return result;
            }, json, errors, stop.Token));
            Assert.Equal(1, JsonSerializer.Deserialize<ControlResponse>(json.ToString())!.Status!.CommandNumber);
            Assert.Empty(errors.ToString());
        }
        finally { dir.Delete(recursive: true); }
    }
}
