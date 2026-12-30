using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using TunPilot.Core;

namespace TunPilot.Routing;

internal sealed record RoutingSnapshot(DirectAppMatcher DirectApps, CompiledRule[] Rules,
    IReadOnlyList<Outbound.Socks5> Proxies, DnsPolicy Dns);

public sealed record DnsPolicy(string Mode, IPAddress? Server);

internal static class RoutingConfiguration
{
    private sealed record Configuration(Rule?[] Rules)
    {
        public Proxy?[] Outbounds { get; init; } = [];
        public DirectAppRule?[] DirectApps { get; init; } = [];
        public DnsOptions Dns { get; init; } = new("Observe");
    }

    private sealed record DnsOptions(string Mode, string? Server = null);

    private sealed record Proxy(string Name, string Type, string Host, int Port)
    {
        // 属性缺省兼容旧配置，显式 null 或不完整声明均不能放宽限制。
        [DisallowNull]
        public ProxyCapabilities? Capabilities { get; init; }
    }
    private sealed record Rule(string Type, string Outbound, string? Value = null);

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true
    };

    public static RoutingSnapshot Compile(string json)
    {
        var config = JsonSerializer.Deserialize<Configuration>(json, Options)
            ?? throw Invalid("$", "配置不能为空。");
        var outbounds = LoadOutbounds(config.Outbounds);
        var directApps = new DirectAppMatcher(config.DirectApps);
        var rules = new CompiledRule[config.Rules.Length];

        if (rules.Length == 0)
            throw Invalid("$.rules", "至少需要一条 MATCH 规则。");

        for (int i = 0; i < rules.Length; i++)
        {
            string path = $"$.rules[{i}]";
            var rule = config.Rules[i] ?? throw Invalid(path, "规则不能为空。");
            if (!outbounds.TryGetValue(rule.Outbound, out var outbound))
                throw Invalid($"{path}.outbound", "未定义该出口。");
            if (outbound == Outbound.Direct)
                throw Invalid($"{path}.outbound", "仅 directApps 白名单允许直连。");

            string type = rule.Type.ToUpperInvariant();
            if (type == "MATCH" && i != rules.Length - 1)
                throw Invalid($"{path}.type", "MATCH 只能出现在末尾。");
            if (type != "MATCH" && i == rules.Length - 1)
                throw Invalid($"{path}.type", "最后一条规则必须是 MATCH。");
            if (type == "MATCH" && outbound is not Outbound.Socks5)
                throw Invalid($"{path}.outbound", "MATCH 必须指向已定义的代理出口。");

            rules[i] = CompiledRule.Create(i, type, rule.Value, outbound);
        }

        return new RoutingSnapshot(directApps, rules, Array.AsReadOnly(outbounds.Values.OfType<Outbound.Socks5>().ToArray()),
            LoadDns(config.Dns));
    }

    private static DnsPolicy LoadDns(DnsOptions options)
    {
        if (options.Mode is "Observe" or "Reject" && options.Server is null)
            return new(options.Mode, null);
        if (options.Mode != "ProxyTcp" || options.Server is null || !TryParseAddress(options.Server, out var ip) ||
            ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.IsIPv4MappedToIPv6 ||
            ip.IsIPv6Multicast || ip.IsIPv6LinkLocal ||
            ip.AddressFamily == AddressFamily.InterNetwork && ip.GetAddressBytes()[0] >= 224)
            throw Invalid("$.dns", "Observe 和 Reject 不能指定上游，ProxyTcp 需要单播 IP 地址 server。");
        return new(options.Mode, ip);
    }

    private static Dictionary<string, Outbound> LoadOutbounds(Proxy?[] proxies)
    {
        var outbounds = new Dictionary<string, Outbound>(StringComparer.OrdinalIgnoreCase)
        {
            [Outbound.Direct.Name] = Outbound.Direct,
            [Outbound.Reject.Name] = Outbound.Reject
        };

        for (int i = 0; i < proxies.Length; i++)
        {
            string path = $"$.outbounds[{i}]";
            var proxy = proxies[i] ?? throw Invalid(path, "出口不能为空。");
            if (proxy.Name.Length == 0 || proxy.Name != proxy.Name.Trim() || proxy.Name.Any(char.IsControl))
                throw Invalid($"{path}.name", "出口名称不能为空或包含首尾空白、控制字符。");
            if (outbounds.ContainsKey(proxy.Name))
                throw Invalid($"{path}.name", "出口名称重复或与内置出口重名。");
            if (!proxy.Type.Equals("socks5", StringComparison.OrdinalIgnoreCase))
                throw Invalid($"{path}.type", "仅支持 socks5 代理。");
            if (proxy.Port is < 1 or > 65535)
                throw Invalid($"{path}.port", "端口必须在 1 到 65535 之间。");

            string host = TryParseAddress(proxy.Host, out var address)
                ? address.ToString()
                : NormalizeDomain(proxy.Host, $"{path}.host");
            outbounds.Add(proxy.Name, new Outbound.Socks5(proxy.Name, host, proxy.Port)
            {
                Capabilities = proxy.Capabilities
            });
        }

        return outbounds;
    }

    internal static bool TryParseAddress(string text, [NotNullWhen(true)] out IPAddress? address)
    {
        // IPAddress.TryParse 也接受缩写或八进制 IPv4，配置中只接受标准点分十进制。
        return IPAddress.TryParse(text, out address) &&
            (address.AddressFamily == AddressFamily.InterNetwork
                ? text == address.ToString()
                : !text.StartsWith('[') && !text.Contains('%'));
    }

    internal static string NormalizeDomain(string text, string path)
    {
        try
        {
            return DomainName.Normalize(text);
        }
        catch (ArgumentException)
        {
            throw Invalid(path, "需要有效域名。");
        }
    }

    internal static JsonException Invalid(string path, string message) =>
        new($"{path} {message}", path, null, null);
}
