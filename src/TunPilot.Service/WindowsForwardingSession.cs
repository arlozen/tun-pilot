using System.Net;
using TunPilot.Dns;
using TunPilot.Network;
using TunPilot.Proxy;
using TunPilot.Routing;

namespace TunPilot.Service;

/// <summary>为调用方已启动的 Wintun 会话应用接管配置。停止或读取失败后恢复网络，保留网卡和驱动会话。</summary>
public sealed class WindowsForwardingSession : IAsyncDisposable
{
    private CancellationTokenSource? _stop;
    public TunForwarder Forwarder { get; }
    public DnsAssociationCache Dns { get; }
    public Task Completion { get; }

    public static async Task<WindowsForwardingSession> StartAsync(WintunAdapter adapter,
        TunNetworkConfiguration configuration, RoutingEngine engine, ForwardingOptions? options = null,
        CancellationToken cancellationToken = default, IReadOnlyCollection<IPAddress>? trustedDnsServers = null)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(engine);
        cancellationToken.ThrowIfCancellationRequested();
        if (!adapter.IsOwner || !adapter.IsSessionActive || adapter.HasNetworkChanges)
            throw new InvalidOperationException("需要已启动、尚未接管的自有 Wintun 会话。");

        var addresses = await ProxyAddressBook.ResolveAsync(engine.Proxies, cancellationToken).ConfigureAwait(false);
        var connector = new OutboundConnector((socket, endpoint) =>
            WindowsSocketRouting.BindOutsideTunnel(adapter, socket, endpoint), addresses.Lookup);
        var dns = new DnsAssociationCache(trustedServers: trustedDnsServers);
        var monitor = new WindowsRoutingMonitor(engine, dns);
        try
        {
            var forwarder = new TunForwarder(async (key, token) =>
            {
                var (_, decision) = await monitor.InspectAsync(key, cancellationToken: token).ConfigureAwait(false);
                return decision.Outbound;
            }, connector, options, monitor.CanReuseUdpBinding,
                key => dns.Observe(key.Protocol, key.RemoteAddress, key.RemotePort));
            adapter.ConfigureNetwork(configuration, cancellationToken);
            return new WindowsForwardingSession(adapter, monitor, forwarder, dns, cancellationToken);
        }
        catch
        {
            await monitor.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private WindowsForwardingSession(WintunAdapter adapter, WindowsRoutingMonitor monitor, TunForwarder forwarder,
        DnsAssociationCache dns, CancellationToken cancellationToken)
    {
        _stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Forwarder = forwarder;
        Dns = dns;
        Completion = RunAsync(adapter, monitor, _stop.Token);
    }

    private async Task RunAsync(WintunAdapter adapter, WindowsRoutingMonitor monitor, CancellationToken token)
    {
        try { await Forwarder.RunAsync(adapter, token).ConfigureAwait(false); }
        finally
        {
            try { adapter.RestoreNetwork(); }
            finally { await monitor.DisposeAsync().ConfigureAwait(false); }
        }
    }

    public async ValueTask DisposeAsync()
    {
        using var stop = Interlocked.Exchange(ref _stop, null);
        stop?.Cancel();
        await Completion.ConfigureAwait(false);
    }
}
