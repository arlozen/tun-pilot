using System.Text.Json;
using TunPilot.Service;
using Xunit;

namespace TunPilot.Tests;

public sealed class RuntimeConfigurationTests
{
    internal static string Example => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "examples", "config.json"));

    [Fact]
    public void ExampleLoadsWithoutDriver()
    {
        var config = RuntimeConfiguration.Parse(Example);
        Assert.False(config.AutoStart);
        Assert.Equal(2, config.Network.Addresses.Count);
        Assert.Equal("192.0.2.1", config.Network.Addresses[0].Address.ToString());
        Assert.Equal(126, config.Network.Addresses[1].PrefixLength);
        Assert.Equal(TimeSpan.FromMinutes(10), config.Forwarding.TcpIdleTimeout);
        Assert.Equal("198.51.100.53", Assert.Single(config.TrustedDnsServers!).ToString());
        Assert.Single(config.Engine.Proxies);
    }

    [Theory]
    [InlineData("\"version\": 1", "\"version\": 2")]
    [InlineData("\"version\": 1", "\"version\": 1, \"version\": 1")]
    [InlineData("\"autoStart\"", "\"unknown\"")]
    [InlineData("TunPilot-Lab", " ")]
    [InlineData("192.0.2.1/30", "192.0.2.0/30")]
    [InlineData("192.0.2.1/30", "192.0.2.1/33")]
    [InlineData("198.51.100.0/24", "198.51.100.2/24")]
    [InlineData("198.51.100.0/24", "192.0.2.1/32")]
    [InlineData("198.51.100.0/24", "198.51.100.0/24\", \"198.51.100.1/32")]
    [InlineData("2001:db8:7::/120", "2001:db8:7::%2/120")]
    [InlineData("\"198.51.100.53\"", "null")]
    [InlineData("198.51.100.53", "dns.example")]
    [InlineData("00:00:01", "00:00:00")]
    [InlineData("16384", "0")]
    [InlineData("1048576", "0")]
    [InlineData("MATCH", "INVALID")]
    [InlineData("\"port\": 1080", "\"port\": 1080, \"port\": 1080")]
    public void RejectsInvalidDocument(string original, string replacement)
    {
        var error = Assert.Throws<JsonException>(() => RuntimeConfiguration.Parse(Example.Replace(original, replacement)));
        Assert.NotNull(error.Path);
    }

    [Theory]
    [InlineData("192.0.2.20", "192.0.2.21", true)]
    [InlineData("192.0.2.20", "new.example", false)]
    [InlineData("blocked.example.com", "other.example", true)]
    [InlineData("TunPilot-Lab", "Other", false)]
    [InlineData("198.51.100.53", "198.51.100.54", false)]
    [InlineData("16384", "1024", false)]
    [InlineData("198.51.100.0/24", "198.51.100.0/25", false)]
    public void ClassifiesHotReload(string original, string replacement, bool allowed)
    {
        Assert.Equal(allowed, RuntimeConfiguration.Parse(Example)
            .CanReload(RuntimeConfiguration.Parse(Example.Replace(original, replacement))));
    }
}
