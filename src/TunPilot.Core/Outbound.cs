namespace TunPilot.Core;

/// <summary>新连接的初始出口。若提供 ByDomain，可在建立出口前用本连接的实际域名重新选择。</summary>
public readonly record struct OutboundPlan(Outbound Fallback, Func<string, Outbound>? ByDomain = null)
{
    public Action? OnFallback { get; init; }

    /// <summary>在嗅探结束或跳过嗅探后调用一次，避免把预选出口计入最终决策。</summary>
    public Outbound Select(string? domain)
    {
        if (domain is not null && ByDomain is not null)
            return ByDomain(domain);
        OnFallback?.Invoke();
        return Fallback;
    }
}

/// <summary>分流选定的完整出口。后续建立连接时无需再次按名称查找配置。</summary>
public abstract record Outbound(string Name)
{
    public static Outbound Direct { get; } = new BuiltIn("DIRECT");
    public static Outbound Reject { get; } = new BuiltIn("REJECT");

    private sealed record BuiltIn(string Name) : Outbound(Name);
    public sealed record Socks5(string Name, string Host, int Port) : Outbound(Name);
}
