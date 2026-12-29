using System.Globalization;
using System.Net;
using System.Net.Sockets;
using TunPilot.Core;
using static TunPilot.Routing.RoutingConfiguration;

namespace TunPilot.Routing;

internal sealed record CompiledRule(RoutingDecision Decision, Predicate<ConnectionMetadata> Matches)
{
    public static CompiledRule Create(int index, string type, string? value, Outbound outbound)
    {
        CompiledRule Match(string reason, Predicate<ConnectionMetadata> matches) =>
            new(new RoutingDecision(index, type, value, outbound, reason), matches);

        string rulePath = $"$.rules[{index}]";
        string path = $"{rulePath}.value";
        if (type == "MATCH")
        {
            if (value is not null)
                throw Invalid(path, "MATCH 不接受匹配值。");
            return Match("前面的规则均未命中，使用默认出口。", _ => true);
        }

        if (string.IsNullOrWhiteSpace(value) || value != value.Trim())
            throw Invalid(path, "匹配值不能为空或包含首尾空白。");

        switch (type)
        {
            case "PROCESS-NAME":
            case "PROCESS-PATH":
                string key = ProcessPattern.Normalize(type, value, rulePath);
                bool byPath = type == "PROCESS-PATH";
                return Match(byPath ? $"进程路径为 {value}" : $"进程名为 {value}", c =>
                    string.Equals(byPath ? c.ProcessPath : c.ProcessName, key, StringComparison.OrdinalIgnoreCase));

            case "DOMAIN":
                string domain = NormalizeDomain(value, path);
                return Match($"目标域名为 {value}", c => c.Domain == domain);

            case "DOMAIN-SUFFIX":
                string root = NormalizeDomain(value, path);
                string suffix = "." + root;
                return Match($"目标域名是 {value} 或其子域名", c =>
                    c.Domain is { } name && (name == root || name.EndsWith(suffix, StringComparison.Ordinal)));

            case "IP-CIDR":
                int slash = value.IndexOf('/');
                if (slash <= 0 || !TryParseAddress(value[..slash], out var address) ||
                    !IPNetwork.TryParse(value, out var network) || !address.Equals(network.BaseAddress))
                    throw Invalid(path, "需要有效的 IPv4 或 IPv6 CIDR，网络地址的主机位必须为零。");
                return Match($"目标 IP 位于 {value}", c =>
                    c.DestinationAddress is { } ip && ip.AddressFamily == address.AddressFamily && network.Contains(ip));

            case "DST-PORT":
                if (!ushort.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port == 0)
                    throw Invalid(path, "目标端口必须在 1 到 65535 之间。");
                return Match($"目标端口为 {port}", c => c.DestinationPort == port);

            case "NETWORK":
                var protocol = value.ToUpperInvariant() switch
                {
                    "TCP" => ProtocolType.Tcp,
                    "UDP" => ProtocolType.Udp,
                    _ => throw Invalid(path, "网络协议必须是 TCP 或 UDP。")
                };
                return Match($"网络协议为 {value}", c => c.Protocol == protocol);

            default:
                throw Invalid($"{rulePath}.type", "未知规则类型。");
        }
    }
}
