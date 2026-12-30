using TunPilot.Core;
using TunPilot.Dns;
using TunPilot.Network;
using TunPilot.Routing;

namespace TunPilot.Service;

/// <summary>查询指定连接的归属和分流决策。调用方负责提供已观测的端点，并在结束时释放监视器。</summary>
public sealed class WindowsRoutingMonitor : IAsyncDisposable
{
    private readonly RoutingEngine _engine;
    private readonly DnsAssociationCache? _dns;
    private readonly ProcessMonitor _processes;
    private readonly ConnectionOwnerResolver _resolver;

    public ProcessMonitorMode Mode => _processes.Mode;
    public Exception? EventError => _processes.EventError;
    public Exception? SnapshotError => _processes.SnapshotError;
    internal RouteHistory Routes { get; } = new();

    public WindowsRoutingMonitor(RoutingEngine engine, DnsAssociationCache? dns = null)
    {
        _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        _dns = dns;
        _processes = new ProcessMonitor(new WindowsProcessSnapshotProvider(), new WindowsProcessEventSource());
        _resolver = new ConnectionOwnerResolver(new WindowsConnectionTableProvider(), _processes);
    }

    public async ValueTask<(ConnectionOwnerResult Owner, RoutingDecision Decision)> InspectAsync(
        ConnectionKey connection, string? domain = null, CancellationToken cancellationToken = default)
    {
        var (owner, metadata) = await ResolveAsync(connection, domain, cancellationToken).ConfigureAwait(false);
        return (owner, _engine.Route(metadata));
    }

    internal async ValueTask<OutboundPlan> PlanAsync(ConnectionKey connection, CancellationToken cancellationToken)
    {
        var (owner, metadata) = await ResolveAsync(connection, null, cancellationToken).ConfigureAwait(false);
        return Routes.Plan(_engine, metadata, owner.Status);
    }

    private async ValueTask<(ConnectionOwnerResult Owner, ConnectionMetadata Metadata)> ResolveAsync(
        ConnectionKey connection, string? domain, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(connection);
        // DNS 服务器本身可能也提供应用服务。查询只按服务器端点和进程分流。
        if (connection.RemotePort != 53)
            domain ??= _dns?.Lookup(connection.RemoteAddress);
        var owner = await _resolver.ResolveAsync(connection, cancellationToken).ConfigureAwait(false);
        return (owner, owner.ToMetadata(domain));
    }

    public ValueTask DisposeAsync() => _processes.DisposeAsync();

    internal bool CanReuseUdpBinding(ConnectionKey key) => _resolver.CanReuseUdpBinding(key);
}
