using TunPilot.Core;
using static TunPilot.Routing.RoutingConfiguration;

namespace TunPilot.Routing;

internal sealed record DirectAppRule(
    string Type, string Value, bool IncludeDescendants = true, bool Enabled = true);

internal sealed class DirectAppMatcher
{
    private sealed record Entry(int Index, DirectAppRule Rule);

    private readonly Dictionary<string, Entry> _paths = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Entry> _names = new(StringComparer.OrdinalIgnoreCase);

    public DirectAppMatcher(DirectAppRule?[] rules)
    {
        for (int i = 0; i < rules.Length; i++)
        {
            string path = $"$.directApps[{i}]";
            var rule = rules[i] ?? throw Invalid(path, "白名单条目不能为空。");
            string type = rule.Type.ToUpperInvariant();
            string key = ProcessPattern.Normalize(type, rule.Value, path);
            var entries = type == "PROCESS-PATH" ? _paths : _names;
            if (!entries.TryAdd(key, new Entry(i, rule with { Type = type })))
                throw Invalid($"{path}.value", "白名单中已存在相同的进程名或路径。");
        }
    }

    public RoutingDecision? Match(ConnectionMetadata connection)
    {
        if (_paths.Count == 0 && _names.Count == 0)
            return null;

        if (Find(connection.ProcessPath, connection.ProcessName) is { } self)
            return Direct(self, 0);

        int depth = 1;
        for (var parent = connection.Process?.Parent; parent is not null; parent = parent.Parent, depth++)
        {
            if (Find(parent.ProcessPath, parent.ProcessName) is { Rule.IncludeDescendants: true } entry)
                return Direct(entry, depth);
        }

        return null;
    }

    private Entry? Find(string? path, string? name)
    {
        // 同一进程同时匹配两项时，完整路径的跟随设置优先。
        if (path is not null && _paths.TryGetValue(path, out var exact) && exact.Rule.Enabled)
            return exact;
        if (name is not null && _names.TryGetValue(name, out var named) && named.Rule.Enabled)
            return named;
        return null;
    }

    private static RoutingDecision Direct(Entry entry, int depth)
    {
        var rule = entry.Rule;
        string reason = depth == 0
            ? $"命中直连白名单 {rule.Value}"
            : $"继承自直连白名单 {rule.Value}（上溯 {depth} 级）";
        return new RoutingDecision(entry.Index, rule.Type, rule.Value, Outbound.Direct, reason)
        {
            Source = depth == 0 ? RoutingDecisionSource.DirectApp : RoutingDecisionSource.InheritedDirectApp,
            AncestorDepth = depth
        };
    }
}
