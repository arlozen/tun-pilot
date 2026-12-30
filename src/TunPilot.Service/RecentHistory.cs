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
    private long _denied, _udpDenied, _ipv6Denied;

    public long CapabilityDenied => Interlocked.Read(ref _denied);
    public long UdpDenied => Interlocked.Read(ref _udpDenied);
    public long Ipv6Denied => Interlocked.Read(ref _ipv6Denied);

    public RouteEvent[] Read() => _events.Read();

    public OutboundPlan Plan(RoutingEngine engine, ConnectionMetadata metadata, ConnectionOwnerStatus owner) =>
        engine.Plan(metadata, (decision, sniffed) =>
        {
            var source = sniffed ? "Sniffed" : metadata.Domain is not null ? "Dns" : "None";
            if (decision.CapabilityDenied)
            {
                Interlocked.Increment(ref _denied);
                if (metadata.Protocol == System.Net.Sockets.ProtocolType.Udp)
                    Interlocked.Increment(ref _udpDenied);
                if (metadata.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
                    Interlocked.Increment(ref _ipv6Denied);
            }
            _events.Add(new(DateTimeOffset.UtcNow, metadata.Protocol.ToString(), metadata.DestinationPort,
                owner.ToString(), source, decision.Source.ToString(), decision.RuleIndex, decision.RuleType,
                decision.Outbound switch
                {
                    Outbound.Socks5 => "SOCKS5",
                    Outbound.DnsTcp => "DNS-TCP",
                    _ => decision.Outbound.Name
                }));
        });
}
