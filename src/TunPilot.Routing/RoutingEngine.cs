using System.Diagnostics;
using TunPilot.Core;

namespace TunPilot.Routing;

public sealed class RoutingEngine
{
    // 白名单、普通规则和出口一起替换，单条连接只使用一个版本。
    private volatile RoutingSnapshot _snapshot;

    private RoutingEngine(string json) => _snapshot = RoutingConfiguration.Compile(json);

    /// <summary>当前配置的代理快照，用于接管流量前解析上游地址。</summary>
    public IReadOnlyList<Outbound.Socks5> Proxies => _snapshot.Proxies;

    public static RoutingEngine FromJson(string json) => new(json);

    public static RoutingEngine FromFile(string path) => FromJson(File.ReadAllText(path));

    public void ReloadJson(string json) => _snapshot = RoutingConfiguration.Compile(json);

    public void ReloadFile(string path) => ReloadJson(File.ReadAllText(path));

    public RoutingDecision Route(ConnectionMetadata connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        var snapshot = _snapshot;
        if (snapshot.DirectApps.Match(connection) is { } direct)
            return direct;

        foreach (var rule in snapshot.Rules)
        {
            if (rule.Matches(connection))
                return rule.Decision;
        }

        throw new UnreachableException("通过校验的规则表必须以 MATCH 结尾。");
    }
}
