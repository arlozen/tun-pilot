using System.Diagnostics;
using System.Net.Sockets;
using TunPilot.Core;

namespace TunPilot.Routing;

public sealed class RoutingEngine
{
    // 白名单、普通规则和出口一起替换，单条连接只使用一个版本。
    private volatile RoutingSnapshot _snapshot;

    private RoutingEngine(string json) => _snapshot = RoutingConfiguration.Compile(json);

    /// <summary>当前配置的代理快照，用于接管流量前解析上游地址。</summary>
    public IReadOnlyList<Outbound.Socks5> Proxies => _snapshot.Proxies;

    public DnsPolicy Dns => _snapshot.Dns;

    public static RoutingEngine FromJson(string json) => new(json);

    public static RoutingEngine FromFile(string path) => FromJson(File.ReadAllText(path));

    public void ReloadJson(string json) => _snapshot = RoutingConfiguration.Compile(json);

    public void ReloadFile(string path) => ReloadJson(File.ReadAllText(path));

    public RoutingDecision Route(ConnectionMetadata connection) => Route(_snapshot, connection, out _);

    /// <summary>保留首次观测的规则和进程快照。只有域名规则可能参与匹配时才等待 TCP 首包。</summary>
    public OutboundPlan Plan(ConnectionMetadata connection) => Plan(connection, null);

    /// <summary>回调仅报告最终选中的规则，第二个参数表示是否采用了嗅探名称。</summary>
    public OutboundPlan Plan(ConnectionMetadata connection, Action<RoutingDecision, bool>? selected)
    {
        var snapshot = _snapshot;
        var fallback = Route(snapshot, connection, out bool domainRule);
        bool sniff = domainRule && connection.Protocol == ProtocolType.Tcp && connection.DestinationPort != 53;
        return new(fallback.Outbound, sniff ? ByDomain : null)
        {
            OnFallback = selected is null ? null : () => selected(fallback, false)
        };

        Outbound ByDomain(string domain)
        {
            var actual = new ConnectionMetadata(connection.Protocol, connection.DestinationPort,
                connection.DestinationAddress, domain,
                connection.Process is null ? connection.ProcessName : null,
                connection.Process is null ? connection.ProcessPath : null, connection.Process);
            var decision = Route(snapshot, actual, out _);
            selected?.Invoke(decision, true);
            return decision.Outbound;
        }
    }

    private static RoutingDecision Route(RoutingSnapshot snapshot, ConnectionMetadata connection, out bool domainRule)
    {
        ArgumentNullException.ThrowIfNull(connection);
        domainRule = false;
        if (snapshot.DirectApps.Match(connection) is { } direct)
            return direct;

        foreach (var rule in snapshot.Rules)
        {
            if (rule.Decision.RuleType is "DOMAIN" or "DOMAIN-SUFFIX")
                domainRule = true;
            if (rule.Matches(connection))
                return ApplyPolicy(rule.Decision, snapshot.Dns, connection);
        }

        throw new UnreachableException("通过校验的规则表必须以 MATCH 结尾。");
    }

    private static RoutingDecision ApplyPolicy(RoutingDecision decision, DnsPolicy dns, ConnectionMetadata connection)
    {
        if (decision.Outbound is not Outbound.Socks5 proxy)
            return decision;

        var protocol = connection.Protocol;
        var family = connection.AddressFamily;
        if (connection.DestinationPort == 53)
        {
            if (dns.Mode == "Reject")
                return decision with { Outbound = Outbound.Reject, Reason = "DNS 策略拒绝。" };
            if (dns.Server is { } server)
            {
                protocol = ProtocolType.Tcp;
                family = server.AddressFamily;
                decision = decision with { Outbound = new Outbound.DnsTcp(proxy, server) };
            }
        }
        if (family is { } addressFamily && proxy.Capabilities?.Allows(protocol, addressFamily) == false)
            return decision with
            {
                Outbound = Outbound.Reject,
                Reason = "出口未启用所需协议和地址族。",
                CapabilityDenied = true
            };
        return decision;
    }
}
