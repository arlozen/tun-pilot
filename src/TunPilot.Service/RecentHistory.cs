using TunPilot.Core;
using TunPilot.IPC;
using TunPilot.Network;
using TunPilot.Routing;

namespace TunPilot.Service;

internal sealed class RecentHistory<T>
{
    private const int Capacity = 32;
    private readonly Queue<T> _items = new(Capacity);
    private readonly Lock _gate = new();

    public void Add(T item)
    {
        lock (_gate)
        {
            if (_items.Count == Capacity)
                _items.Dequeue();
            _items.Enqueue(item);
        }
    }

    public T[] Read()
    {
        lock (_gate)
            return _items.ToArray();
    }
}

/// <summary>不保存进程路径、地址、域名、规则值、代理名或原始报文。</summary>
internal sealed class RouteHistory
{
    private readonly RecentHistory<RouteEvent> _events = new();

    public RouteEvent[] Read() => _events.Read();

    public OutboundPlan Plan(RoutingEngine engine, ConnectionMetadata metadata, ConnectionOwnerStatus owner) =>
        engine.Plan(metadata, (decision, sniffed) =>
        {
            var source = sniffed ? "Sniffed" : metadata.Domain is not null ? "Dns" : "None";
            _events.Add(new(DateTimeOffset.UtcNow, metadata.Protocol.ToString(), metadata.DestinationPort,
                owner.ToString(), source, decision.Source.ToString(), decision.RuleIndex, decision.RuleType,
                decision.Outbound is Outbound.Socks5 ? "SOCKS5" : decision.Outbound.Name));
        });
}
