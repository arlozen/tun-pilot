using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using TunPilot.Core;
using TunPilot.Routing;
using Xunit;

namespace TunPilot.Tests;

public sealed class RoutingEngineTests
{
    [Fact]
    public void OnlyTcpFlowsThatReachDomainRulesNeedSniffing()
    {
        var engine = RoutingEngine.FromJson("""
            {
              "directApps": [{"type":"PROCESS-NAME","value":"parent.exe"}],
              "outbounds": [{"name":"Lab","type":"socks5","host":"proxy.example","port":1080}],
              "rules": [
                {"type":"IP-CIDR","value":"192.0.2.0/24","outbound":"REJECT"},
                {"type":"DOMAIN","value":"site.example","outbound":"Lab"},
                {"type":"PROCESS-NAME","value":"app.exe","outbound":"REJECT"},
                {"type":"MATCH","outbound":"Lab"}
              ]
            }
            """);
        var ip = IPAddress.Parse("198.51.100.1");
        var parent = new ProcessSnapshot(new(101, DateTimeOffset.UnixEpoch), "parent.exe");
        var child = new ProcessSnapshot(new(102, DateTimeOffset.UnixEpoch), "app.exe", parent: parent);
        var inherited = engine.Plan(new(ProtocolType.Tcp, 80, ip, process: child));
        Assert.Same(Outbound.Direct, inherited.Fallback);
        Assert.Null(inherited.ByDomain);
        Assert.Null(engine.Plan(new(ProtocolType.Tcp, 80, IPAddress.Parse("192.0.2.7"))).ByDomain);
        Assert.Null(engine.Plan(new(ProtocolType.Tcp, 53, ip)).ByDomain);
        Assert.Null(engine.Plan(new(ProtocolType.Udp, 443, ip)).ByDomain);
        Assert.Null(WithRule("DST-PORT", "80").Plan(new(ProtocolType.Tcp, 443, ip)).ByDomain);

        var app = new ProcessSnapshot(child.Identity, "app.exe");
        foreach (var metadata in new ConnectionMetadata[]
        {
            new(ProtocolType.Tcp, 443, ip, "site.example", process: app),
            new(ProtocolType.Tcp, 443, ip, "site.example", processName: "app.exe")
        })
        {
            var plan = engine.Plan(metadata);
            Assert.Equal("Lab", plan.Fallback.Name);
            Assert.NotNull(plan.ByDomain);
            Assert.Same(Outbound.Reject, plan.ByDomain("other.example"));
        }
    }

    [Fact]
    public void ExampleSelectsFirstMatchAndReturnsItsEndpointAndReason()
    {
        var engine = RoutingEngine.FromFile(Path.Combine(AppContext.BaseDirectory, "examples", "routing.json"));
        var connection = new ConnectionMetadata(ProtocolType.Tcp, 443, domain: "api.example.com");

        var decision = engine.Route(connection);

        Assert.Equal(2, decision.RuleIndex);
        Assert.Equal("DOMAIN-SUFFIX", decision.RuleType);
        Assert.Equal("example.com", decision.RuleValue);
        Assert.Contains("example.com", decision.Reason);
        Assert.Equal(new Outbound.Socks5("LAB", "192.0.2.10", 1080), decision.Outbound);

        var blocked = engine.Route(new ConnectionMetadata(ProtocolType.Tcp, 443, domain: "blocked.example.com"));
        Assert.Equal(0, blocked.RuleIndex);
        Assert.Same(Outbound.Reject, blocked.Outbound);
    }

    [Fact]
    public void RuleOrderWinsOverSpecificityAndMissingMetadataSkipsTheRule()
    {
        var engine = RoutingEngine.FromJson("""
            {
              "outbounds": [{ "name": "Lab", "type": "socks5", "host": "proxy.example", "port": 1080 }],
              "rules": [
                { "type": "PROCESS-NAME", "value": "app.exe", "outbound": "REJECT" },
                { "type": "DOMAIN-SUFFIX", "value": "example.com", "outbound": "Lab" },
                { "type": "DOMAIN", "value": "api.example.com", "outbound": "REJECT" },
                { "type": "IP-CIDR", "value": "203.0.113.0/24", "outbound": "REJECT" },
                { "type": "MATCH", "outbound": "Lab" }
              ]
            }
            """);
        var ip = IPAddress.Parse("203.0.113.7");

        Assert.Equal(0, engine.Route(new ConnectionMetadata(ProtocolType.Tcp, 80, ip, "api.example.com", "app.exe")).RuleIndex);
        Assert.Equal(1, engine.Route(new ConnectionMetadata(ProtocolType.Tcp, 80, ip, "api.example.com")).RuleIndex);
        Assert.Equal(3, engine.Route(new ConnectionMetadata(ProtocolType.Tcp, 80, ip)).RuleIndex);

        var fallback = engine.Route(new ConnectionMetadata(ProtocolType.Tcp, 80, domain: "other.example"));
        Assert.Equal(4, fallback.RuleIndex);
        Assert.Equal("MATCH", fallback.RuleType);
        Assert.Null(fallback.RuleValue);
        Assert.Contains("默认", fallback.Reason);
        Assert.Equal(new Outbound.Socks5("Lab", "proxy.example", 1080), fallback.Outbound);
    }

    [Theory]
    [InlineData("DOMAIN", "EXAMPLE.COM.", "example.com", true)]
    [InlineData("domain", "example.com", "API.EXAMPLE.COM.", false)]
    [InlineData("DOMAIN-SUFFIX", "example.com", "EXAMPLE.COM.", true)]
    [InlineData("DOMAIN-SUFFIX", "Example.Com.", "a.b.EXAMPLE.com", true)]
    [InlineData("DOMAIN-SUFFIX", "example.com", "notexample.com", false)]
    [InlineData("DOMAIN-SUFFIX", "example.com", "example.com.invalid", false)]
    [InlineData("DOMAIN-SUFFIX", "bücher.example", "shop.xn--bcher-kva.example", true)]
    [InlineData("DOMAIN", "xn--bcher-kva.example", "BÜCHER.example.", true)]
    public void DomainRulesMatchWholeLabels(string type, string value, string domain, bool expected)
    {
        var engine = WithRule(type, value);
        var connection = new ConnectionMetadata(ProtocolType.Tcp, 443, domain: domain);

        Assert.Equal(expected, engine.Route(connection).Outbound == Outbound.Reject);
    }

    [Theory]
    [InlineData("PROCESS-NAME", "App.exe", "app.EXE", null, true)]
    [InlineData("PROCESS-NAME", "app.exe", null, @"D:\Tools\App.exe", true)]
    [InlineData("PROCESS-NAME", "app.exe", "otherapp.exe", null, false)]
    [InlineData("PROCESS-PATH", @"C:\Tools\App.exe", null, "c:/TOOLS/app.exe", true)]
    [InlineData("PROCESS-PATH", @"C:\Tools\App.exe", null, @"D:\Tools\App.exe", false)]
    [InlineData("PROCESS-PATH", @"\\server\share\App.exe", null, "//SERVER/share/app.exe", true)]
    [InlineData("PROCESS-PATH", @"C:\Tools\App.exe", "App.exe", null, false)]
    public void ProcessRulesUseWindowsFileNamesAndFullPaths(
        string type, string value, string? name, string? path, bool expected)
    {
        var connection = new ConnectionMetadata(ProtocolType.Tcp, 80,
            domain: "example.com", processName: name, processPath: path);

        Assert.Equal(expected, WithRule(type, value).Route(connection).Outbound == Outbound.Reject);
    }

    [Theory]
    [InlineData("0.0.0.0/0", "203.0.113.42", true)]
    [InlineData("0.0.0.0/0", "::ffff:203.0.113.42", false)]
    [InlineData("192.0.2.128/25", "192.0.2.127", false)]
    [InlineData("192.0.2.128/25", "192.0.2.128", true)]
    [InlineData("192.0.2.128/25", "192.0.2.255", true)]
    [InlineData("192.0.2.42/32", "192.0.2.43", false)]
    [InlineData("192.0.2.42/32", "192.0.2.42", true)]
    [InlineData("::/0", "192.0.2.42", false)]
    [InlineData("2001:db8::/32", "2001:db8:1234::7", true)]
    [InlineData("2001:db8::/32", "2001:db9::7", false)]
    [InlineData("2001:db8::1/128", "2001:db8::1", true)]
    public void CidrMatchesOnlyInsideTheSameAddressFamily(string cidr, string ip, bool expected)
    {
        var connection = new ConnectionMetadata(ProtocolType.Tcp, 443, IPAddress.Parse(ip));

        Assert.Equal(expected, WithRule("IP-CIDR", cidr).Route(connection).Outbound == Outbound.Reject);
    }

    [Theory]
    [InlineData("DST-PORT", "1", 1, ProtocolType.Tcp, true)]
    [InlineData("DST-PORT", "65535", 65535, ProtocolType.Udp, true)]
    [InlineData("DST-PORT", "443", 8443, ProtocolType.Tcp, false)]
    [InlineData("NETWORK", "tcp", 53, ProtocolType.Tcp, true)]
    [InlineData("network", "UDP", 53, ProtocolType.Udp, true)]
    [InlineData("NETWORK", "UDP", 53, ProtocolType.Tcp, false)]
    public void PortAndProtocolMatchIndependently(
        string type, string value, int port, ProtocolType protocol, bool expected)
    {
        var connection = new ConnectionMetadata(protocol, port, domain: "example.org");

        Assert.Equal(expected, WithRule(type, value).Route(connection).Outbound == Outbound.Reject);
    }

    private static RoutingEngine WithRule(string type, string value) => RoutingEngine.FromJson($$"""
        {
          "outbounds": [{ "name": "Lab", "type": "socks5", "host": "proxy.example", "port": 1080 }],
          "rules": [
            { "type": "{{type}}", "value": {{JsonSerializer.Serialize(value)}}, "outbound": "reject" },
            { "type": "MATCH", "outbound": "Lab" }
          ]
        }
        """);
}
