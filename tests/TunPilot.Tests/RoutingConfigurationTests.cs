using System.Net.Sockets;
using System.Text.Json;
using TunPilot.Core;
using TunPilot.Routing;
using Xunit;

namespace TunPilot.Tests;

public sealed class RoutingConfigurationTests
{
    private static readonly string DefaultOnly = WithRules("""{"type":"MATCH","outbound":"Default"}""");
    private static readonly ConnectionMetadata Request = new(ProtocolType.Tcp, 443, domain: "example.com");

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("""{"rules":null}""")]
    [InlineData("""{"outbounds":null,"rules":[]}""")]
    [InlineData("""{"rules":[]}""")]
    [InlineData("""{"rules":[null]}""")]
    [InlineData("""{"outbounds":[{"name":"Lab","type":"socks5","host":"proxy.example","port":1080}],"rules":[],"rules":[{"type":"MATCH","outbound":"Lab"}]}""")]
    public void RejectsMalformedOrAmbiguousConfigurations(string json)
    {
        Assert.Throws<JsonException>(() => RoutingEngine.FromJson(json));
    }

    [Theory]
    [InlineData("""{"type":"MATCH","outbound":null}""")]
    [InlineData("""{"outbound":"Default"}""")]
    [InlineData("""{"type":"MATCH"}""")]
    [InlineData("""{"type":"MATCH","outbound":"Default","outbond":"REJECT"}""")]
    [InlineData("""{"type":"MATCH","outbound":"REJECT","outbound":"Default"}""")]
    [InlineData("""{"type":"DOMAIN","value":"example.com","outbound":"REJECT"}""")]
    [InlineData("""{"type":"MATCH","value":"*","outbound":"Default"}""")]
    [InlineData("""{"type":"MATCH","outbound":"Default"},{"type":"MATCH","outbound":"Default"}""")]
    public void RejectsMalformedRules(string rules)
    {
        Assert.Throws<JsonException>(() => RoutingEngine.FromJson(WithRules(rules)));
    }

    [Theory]
    [InlineData("""{"type":"MATCH","outbound":"missing"}""")]
    [InlineData("""{"type":"MATCH","outbound":"DIRECT"}""")]
    [InlineData("""{"type":"MATCH","outbound":"reject"}""")]
    [InlineData("""{"type":"PROCESS-NAME","value":"app.exe","outbound":"Direct"},{"type":"MATCH","outbound":"Default"}""")]
    [InlineData("""{"type":"DST-PORT","value":"443","outbound":"DIRECT"},{"type":"MATCH","outbound":"Default"}""")]
    [InlineData("""{"type":"IP-CIDR","value":"198.51.100.0/24","outbound":"direct"},{"type":"MATCH","outbound":"Default"}""")]
    public void OnlyDirectAppsCanSelectDirectAndMatchRequiresProxy(string rules)
    {
        var error = Assert.Throws<JsonException>(() => RoutingEngine.FromJson(WithRules(rules)));
        Assert.Equal("$.rules[0].outbound", error.Path);
    }

    [Theory]
    [InlineData("null", "$.directApps")]
    [InlineData("[null]", "$.directApps[0]")]
    [InlineData("""[{"type":"PROCESS-NAME"}]""", "$.directApps[0]")]
    [InlineData("""[{"value":"app.exe"}]""", "$.directApps[0]")]
    [InlineData("""[{"type":"DOMAIN","value":"example.com"}]""", "$.directApps[0].type")]
    [InlineData("""[{"type":"PROCESS-NAME","value":"*"}]""", "$.directApps[0].value")]
    [InlineData("""[{"type":"PROCESS-NAME","value":" app.exe"}]""", "$.directApps[0].value")]
    [InlineData("""[{"type":"PROCESS-PATH","value":"app.exe","enabled":false}]""", "$.directApps[0].value")]
    [InlineData("""[{"type":"PROCESS-PATH","value":"C:/../app.exe"}]""", "$.directApps[0].value")]
    [InlineData("""[{"type":"PROCESS-NAME","value":"app.exe","enabled":"false"}]""", "$.directApps[0].enabled")]
    [InlineData("""[{"type":"PROCESS-NAME","value":"app.exe","includeDescendants":1}]""", "$.directApps[0].includeDescendants")]
    [InlineData("""[{"type":"PROCESS-NAME","value":"app.exe","outbound":"DIRECT"}]""", "$.directApps[0].outbound")]
    [InlineData("""
        [{"type":"PROCESS-NAME","value":"app.exe"},{"type":"process-name","value":"APP.EXE"}]
        """, "$.directApps[1].value")]
    [InlineData("""
        [{"type":"PROCESS-PATH","value":"C:/Apps/app.exe"},{"type":"PROCESS-PATH","value":"c:\\apps\\App.exe"}]
        """, "$.directApps[1].value")]
    public void ValidatesDirectAppsWithJsonPath(string apps, string path)
    {
        string json = $$"""
            {
              "outbounds": [{ "name": "Lab", "type": "socks5", "host": "proxy.example", "port": 1080 }],
              "directApps": {{apps}},
              "rules": [{ "type": "MATCH", "outbound": "Lab" }]
            }
            """;

        var error = Assert.Throws<JsonException>(() => RoutingEngine.FromJson(json));
        Assert.Equal(path, error.Path);
    }

    [Theory]
    [InlineData("BOGUS", "example.com", "type")]
    [InlineData("PROCESS-NAME", "", "value")]
    [InlineData("PROCESS-NAME", "app/*.exe", "value")]
    [InlineData("PROCESS-PATH", "app.exe", "value")]
    [InlineData("PROCESS-PATH", "C:/Tools/", "value")]
    [InlineData("PROCESS-PATH", "C:/../app.exe", "value")]
    [InlineData("DOMAIN", "https://example.com", "value")]
    [InlineData("DOMAIN", "192.0.2.5", "value")]
    [InlineData("DOMAIN-SUFFIX", "*.example.com", "value")]
    [InlineData("DOMAIN-SUFFIX", "example..com", "value")]
    [InlineData("IP-CIDR", "192.0.2.0", "value")]
    [InlineData("IP-CIDR", "192.0.2.1/24", "value")]
    [InlineData("IP-CIDR", "192.0.2.0/33", "value")]
    [InlineData("IP-CIDR", "2001:db8::/129", "value")]
    [InlineData("IP-CIDR", "010.0.0.0/8", "value")]
    [InlineData("DST-PORT", "0", "value")]
    [InlineData("DST-PORT", "65536", "value")]
    [InlineData("DST-PORT", "+443", "value")]
    [InlineData("NETWORK", "ICMP", "value")]
    [InlineData("NETWORK", null, "value")]
    public void RejectsBadConditionsWithJsonPath(string type, string? value, string field)
    {
        string json = WithRules($$"""
            { "type": "{{type}}", "value": {{JsonSerializer.Serialize(value)}}, "outbound": "REJECT" },
            { "type": "MATCH", "outbound": "Default" }
            """);

        var error = Assert.Throws<JsonException>(() => RoutingEngine.FromJson(json));
        Assert.Equal($"$.rules[0].{field}", error.Path);
    }

    [Theory]
    [InlineData("null", "$.outbounds[0]")]
    [InlineData("""{"name":" ","type":"socks5","host":"proxy.example","port":1080}""", "$.outbounds[0].name")]
    [InlineData("""{"name":"Direct","type":"socks5","host":"proxy.example","port":1080}""", "$.outbounds[0].name")]
    [InlineData("""{"name":"REJECT","type":"socks5","host":"proxy.example","port":1080}""", "$.outbounds[0].name")]
    [InlineData("""{"name":"Lab","type":"http","host":"proxy.example","port":1080}""", "$.outbounds[0].type")]
    [InlineData("""{"name":"Lab","type":"socks5","host":"proxy.example:1080","port":1080}""", "$.outbounds[0].host")]
    [InlineData("""{"name":"Lab","type":"socks5","host":"192.0.2.999","port":1080}""", "$.outbounds[0].host")]
    [InlineData("""{"name":"Lab","type":"socks5","host":"127.1","port":1080}""", "$.outbounds[0].host")]
    [InlineData("""{"name":"Lab","type":"socks5","host":"proxy.example","port":0}""", "$.outbounds[0].port")]
    [InlineData("""{"name":"Lab","type":"socks5","host":"proxy.example","port":65536}""", "$.outbounds[0].port")]
    [InlineData("""
        {"name":"Lab","type":"socks5","host":"proxy.example","port":1080},
        {"name":"LAB","type":"socks5","host":"proxy.example","port":1081}
        """, "$.outbounds[1].name")]
    public void ValidatesEvenUnreferencedOutbounds(string outbounds, string path)
    {
        string json = $$"""
            {
              "outbounds": [
                {{outbounds}},
                { "name": "Default", "type": "socks5", "host": "proxy.example", "port": 1080 }
              ],
              "rules": [{ "type": "MATCH", "outbound": "Default" }]
            }
            """;

        var error = Assert.Throws<JsonException>(() => RoutingEngine.FromJson(json));
        Assert.Equal(path, error.Path);
    }

    [Fact]
    public void ReloadReplacesRulesAndEndpointsTogetherAndKeepsPriorDecisionsValid()
    {
        var engine = RoutingEngine.FromJson(ProxyConfig("Proxy.Example."));
        var original = engine.Route(Request);
        Assert.Equal(new Outbound.Socks5("Lab", "proxy.example", 1080), original.Outbound);

        string invalid = ProxyConfig("192.0.2.99", "missing");
        var error = Assert.Throws<JsonException>(() => engine.ReloadJson(invalid));
        Assert.Equal("$.rules[1].outbound", error.Path);
        Assert.Equal(original, engine.Route(Request));

        engine.ReloadJson(ProxyConfig("2001:db8::1"));
        Assert.Equal(new Outbound.Socks5("Lab", "2001:db8::1", 1080), engine.Route(Request).Outbound);
        engine.ReloadJson(DefaultOnly);
        Assert.Equal(new Outbound.Socks5("Default", "proxy.example", 1080), engine.Route(Request).Outbound);
        Assert.Equal(new Outbound.Socks5("Lab", "proxy.example", 1080), original.Outbound);
    }

    [Fact]
    public void ConcurrentDecisionsUseOneCompleteConfiguration()
    {
        const string second = """
            {
              "outbounds": [{ "name": "Lab", "type": "socks5", "host": "192.0.2.20", "port": 1081 }],
              "rules": [{ "type": "MATCH", "outbound": "Lab" }]
            }
            """;
        string first = ProxyConfig("192.0.2.10");
        var engine = RoutingEngine.FromJson(first);
        var expected = new[] { engine.Route(Request), RoutingEngine.FromJson(second).Route(Request) };

        Parallel.For(0, 1000, i =>
        {
            if (i % 4 == 0)
                engine.ReloadJson(i % 8 == 0 ? first : second);

            Assert.Contains(engine.Route(Request), expected);
        });
    }

    [Fact]
    public void FailedFileReloadRetainsLastValidRules()
    {
        var engine = RoutingEngine.FromJson(DefaultOnly);
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, ProxyConfig("192.0.2.55"));
            engine.ReloadFile(path);
            var active = engine.Route(Request);
            Assert.Equal(new Outbound.Socks5("Lab", "192.0.2.55", 1080), active.Outbound);

            File.WriteAllText(path, "{");
            Assert.Throws<JsonException>(() => engine.ReloadFile(path));
            Assert.Equal(active, engine.Route(Request));

            File.Delete(path);
            Assert.Throws<FileNotFoundException>(() => engine.ReloadFile(path));
            Assert.Equal(active, engine.Route(Request));
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static string WithRules(string rules) => $$"""
        {
          "outbounds": [{ "name": "Default", "type": "socks5", "host": "proxy.example", "port": 1080 }],
          "rules": [{{rules}}]
        }
        """;

    private static string ProxyConfig(string host, string fallback = "Lab") => $$"""
        {
          "outbounds": [{ "name": "Lab", "type": "SOCKS5", "host": "{{host}}", "port": 1080 }],
          "rules": [
            { "type": "DST-PORT", "value": "443", "outbound": "lab" },
            { "type": "match", "outbound": "{{fallback}}" }
          ]
        }
        """;
}
