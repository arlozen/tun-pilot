using TunPilot.Core;

namespace TunPilot.Routing;

public enum RoutingDecisionSource
{
    Rule,
    DirectApp,
    InheritedDirectApp
}

/// <summary>RuleIndex 是来源数组的下标。普通规则对应 rules，直连及继承对应 directApps。</summary>
public sealed record RoutingDecision(
    int RuleIndex,
    string RuleType,
    string? RuleValue,
    Outbound Outbound,
    string Reason)
{
    public RoutingDecisionSource Source { get; init; } = RoutingDecisionSource.Rule;
    public bool CapabilityDenied { get; init; }

    /// <summary>继承时到命中祖先的距离。父进程为 1，祖父进程为 2，未继承为 0。</summary>
    public int AncestorDepth { get; init; }
}
