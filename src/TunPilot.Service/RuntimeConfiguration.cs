using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using TunPilot.Network;
using TunPilot.Routing;

namespace TunPilot.Service;

/// <summary>完整校验一份配置后再交给控制器。读取配置不访问驱动、系统路由和 DNS。</summary>
internal sealed class RuntimeConfiguration
{
    private sealed record Document(int Version, Tunnel Tun, JsonElement Routing)
    {
        public bool AutoStart { get; init; }
        public ForwardingOptions Forwarding { get; init; } = new();
        public string?[]? TrustedDnsServers { get; init; }
        public LogOptions Logging { get; init; } = new();
    }

    private sealed record Tunnel(string Name, string?[] Addresses, string?[] Routes)
    {
        public string?[] ExcludedRoutes { get; init; } = [];
        public ushort RouteMetric { get; init; } = 1;
    }

    internal sealed record LogOptions
    {
        public int StatusIntervalSeconds { get; init; } = 5;
        public int MaxBytes { get; init; } = 1048576;
    }

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false
    };

    public string Name { get; }
    public bool AutoStart { get; }
    public TunNetworkConfiguration Network { get; }
    public ForwardingOptions Forwarding { get; }
    public IPAddress[]? TrustedDnsServers { get; }
    public LogOptions Logging { get; }
    public string RoutingJson { get; }
    public RoutingEngine Engine { get; }
    private readonly HashSet<string> _startupHosts;

    public static RuntimeConfiguration Load(string path) => Parse(File.ReadAllText(path));

    internal static RuntimeConfiguration Parse(string json) => new(
        JsonSerializer.Deserialize<Document>(json, Options) ?? throw new JsonException("运行配置不能为空。"));

    private RuntimeConfiguration(Document config)
    {
        if (config.Version != 1)
            throw Invalid("$.version", "仅支持版本 1。");
        AutoStart = config.AutoStart;
        Logging = config.Logging;
        if (Logging.StatusIntervalSeconds is < 1 or > 3600 || Logging.MaxBytes is < 4096 or > 104857600)
            throw Invalid("$.logging", "状态间隔需在 1 到 3600 秒之间，日志上限需在 4096 到 104857600 字节之间。");
        Name = config.Tun.Name;
        Forwarding = config.Forwarding;
        try { Forwarding.Validate(); }
        catch (ArgumentException error) { throw Invalid("$.forwarding", error.Message); }

        Network = new()
        {
            Addresses = config.Tun.Addresses.Select((s, i) => ParseCidr(s, $"$.tun.addresses[{i}]")).ToArray(),
            Routes = Prefixes(config.Tun.Routes, "$.tun.routes"),
            ExcludedRoutes = Prefixes(config.Tun.ExcludedRoutes, "$.tun.excludedRoutes"),
            RouteMetric = config.Tun.RouteMetric
        };
        try
        {
            WintunAdapter.ValidateName(Name);
            Network.Validate();
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException)
        {
            throw Invalid("$.tun", error.Message);
        }

        TrustedDnsServers = config.TrustedDnsServers?.Select((s, i) =>
            ParseIp(s, $"$.trustedDnsServers[{i}]")).ToArray();
        RoutingJson = config.Routing.GetRawText();
        try { Engine = RoutingEngine.FromJson(RoutingJson); }
        catch (JsonException error)
        {
            throw Invalid("$.routing" + error.Path?.TrimStart('$'), error.Message);
        }
        _startupHosts = Engine.Proxies.Select(proxy => proxy.Host).ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    // 只替换规则与出口。会话创建时解析过的域名才可以出现在热重载中。
    public bool CanReload(RuntimeConfiguration next) =>
        Name == next.Name && AutoStart == next.AutoStart && Logging == next.Logging &&
        Forwarding == next.Forwarding && Network.RouteMetric == next.Network.RouteMetric &&
        Network.Addresses.SequenceEqual(next.Network.Addresses) &&
        Network.Routes.SequenceEqual(next.Network.Routes) &&
        Network.ExcludedRoutes.SequenceEqual(next.Network.ExcludedRoutes) &&
        (TrustedDnsServers is null ? next.TrustedDnsServers is null :
            next.TrustedDnsServers is not null && TrustedDnsServers.SequenceEqual(next.TrustedDnsServers)) &&
        next.Engine.Proxies.All(proxy => IPAddress.TryParse(proxy.Host, out _) ||
            _startupHosts.Contains(proxy.Host));

    private static IPNetwork[] Prefixes(string?[] entries, string path) =>
        entries.Select((value, i) =>
        {
            string field = $"{path}[{i}]";
            var item = ParseCidr(value, field);
            var network = new IPNetwork(item.Address, item.PrefixLength);
            if (!network.BaseAddress.Equals(item.Address))
                throw Invalid(field, "网段主机位必须为零。");
            return network;
        }).ToArray();

    private static TunAddress ParseCidr(string? value, string path)
    {
        int slash = value?.IndexOf('/') ?? -1;
        if (value is null || slash < 1 || !int.TryParse(value.AsSpan(slash + 1), NumberStyles.None,
            CultureInfo.InvariantCulture, out int length))
            throw Invalid(path, "需要 IP 地址和前缀长度。");
        var ip = ParseIp(value[..slash], path);
        if (length > ip.GetAddressBytes().Length * 8)
            throw Invalid(path, "前缀长度越界。");
        return new(ip, length);
    }

    private static IPAddress ParseIp(string? value, string path)
    {
        if (!IPAddress.TryParse(value, out var ip) || value.Contains('%') || value.StartsWith('[') ||
            ip.IsIPv4MappedToIPv6 || (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                ip.ToString() != value))
            throw Invalid(path, "需要无作用域的 IPv4 或 IPv6 地址。");
        return ip;
    }

    private static JsonException Invalid(string path, string message) =>
        new($"{path} {message}", path, null, null);
}
