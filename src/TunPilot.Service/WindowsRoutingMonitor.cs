using TunPilot.Network;
using TunPilot.Routing;

namespace TunPilot.Service;

/// <summary>查询指定连接的归属和分流决策。调用方负责提供已观测的端点，并在结束时释放监视器。</summary>
public sealed class WindowsRoutingMonitor : IAsyncDisposable
{
    private readonly RoutingEngine _engine;
    private readonly ProcessMonitor _processes;
    private readonly ConnectionOwnerResolver _resolver;

    public ProcessMonitorMode Mode => _processes.Mode;
    public Exception? EventError => _processes.EventError;
    public Exception? SnapshotError => _processes.SnapshotError;

    public WindowsRoutingMonitor(RoutingEngine engine)
    {
        _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        _processes = new ProcessMonitor(new WindowsProcessSnapshotProvider(), new WindowsProcessEventSource());
        _resolver = new ConnectionOwnerResolver(new WindowsConnectionTableProvider(), _processes);
    }

    public async ValueTask<(ConnectionOwnerResult Owner, RoutingDecision Decision)> InspectAsync(
        ConnectionKey connection, string? domain = null, CancellationToken cancellationToken = default)
    {
        var owner = await _resolver.ResolveAsync(connection, cancellationToken).ConfigureAwait(false);
        return (owner, _engine.Route(owner.ToMetadata(domain)));
    }

    public ValueTask DisposeAsync() => _processes.DisposeAsync();

    internal bool CanReuseUdpBinding(ConnectionKey key) => _resolver.CanReuseUdpBinding(key);
}
