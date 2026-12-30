using TunPilot.Dns;
using TunPilot.Network;

namespace TunPilot.Service;

internal enum ForwardingState { Stopped, Starting, Running, Stopping, Faulted }

internal interface IForwardingSession : IAsyncDisposable
{
    Task Completion { get; }
    string AdapterName { get; }
    TunForwarder Forwarder { get; }
    DnsAssociationCache Dns { get; }
    WindowsRoutingMonitor? Monitor => null;
    ProxyMonitor? Proxies => null;
}

/// <summary>自有网卡在转发器停止、网络恢复和监视器释放之后关闭。</summary>
internal sealed class OwnedSession(WintunAdapter adapter, WindowsForwardingSession session) : IForwardingSession
{
    public Task Completion => session.Completion;
    public string AdapterName => adapter.Name;
    public TunForwarder Forwarder => session.Forwarder;
    public DnsAssociationCache Dns => session.Dns;
    public WindowsRoutingMonitor Monitor => session.Monitor;
    public ProxyMonitor Proxies => session.Proxies;

    public static async Task<IForwardingSession> StartAsync(RuntimeConfiguration config, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var adapter = WintunAdapter.CreateForSession(config.Name);
        try
        {
            adapter.StartSession();
            var session = await WindowsForwardingSession.StartAsync(adapter, config.Network, config.Engine,
                config.Forwarding, token, config.TrustedDnsServers).ConfigureAwait(false);
            return new OwnedSession(adapter, session);
        }
        catch
        {
            await adapter.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        try { await session.DisposeAsync().ConfigureAwait(false); }
        finally { await adapter.DisposeAsync().ConfigureAwait(false); }
    }
}

internal sealed record ForwardingStatus(ForwardingState State, long Revision = 0,
    DateTimeOffset? StartedAt = null, string? Adapter = null, TunForwarder? Forwarder = null,
    DnsAssociationCache? Dns = null, Exception? Error = null,
    WindowsRoutingMonitor? Monitor = null, RuntimeConfiguration? Configuration = null, ProxyMonitor? Proxies = null);

/// <summary>命令按序执行。停止可以打断正在进行的启动，旧会话的完成通知不能停止新会话。</summary>
internal sealed class ForwardingController(
    Func<RuntimeConfiguration, CancellationToken, Task<IForwardingSession>> start) : IAsyncDisposable
{
    private readonly SemaphoreSlim _gate = new(1);
    private readonly Lock _sync = new();
    private CancellationTokenSource? _starting;
    private IForwardingSession? _session;
    private bool _disposed;
    private volatile ForwardingStatus _status = new(ForwardingState.Stopped);

    public ForwardingStatus Status => _status;

    public async Task StartAsync(RuntimeConfiguration config, bool restart = false)
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_session is not null && !restart)
                return;
            using var startup = new CancellationTokenSource();
            lock (_sync) _starting = startup;
            try
            {
                if (_session is not null)
                    await CloseAsync().ConfigureAwait(false);

                _status = new(ForwardingState.Starting, _status.Revision, Adapter: config.Name);
                var active = await start(config, startup.Token).ConfigureAwait(false);
                _session = active;
                if (startup.IsCancellationRequested || active.Completion.IsCompleted)
                {
                    await CloseAsync().ConfigureAwait(false);
                    startup.Token.ThrowIfCancellationRequested();
                    throw new IOException("启动期间转发会话已结束。");
                }
                _status = new(ForwardingState.Running, _status.Revision + 1,
                    DateTimeOffset.UtcNow, active.AdapterName, active.Forwarder, active.Dns,
                    Monitor: active.Monitor, Configuration: config, Proxies: active.Proxies);
                _ = ObserveAsync(active);
            }
            catch (OperationCanceledException) when (startup.IsCancellationRequested && _session is null)
            {
                _status = new(ForwardingState.Stopped, _status.Revision);
                throw;
            }
            catch (Exception error)
            {
                _status = new(ForwardingState.Faulted, _status.Revision, Error: error);
                throw;
            }
            finally
            {
                lock (_sync) _starting = null;
            }
        }
        finally { _gate.Release(); }
    }

    public async Task ReloadAsync(RuntimeConfiguration next)
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_status.Configuration is not { } config)
                throw new InvalidOperationException("转发尚未运行。");
            if (!config.CanReload(next))
                throw new InvalidOperationException("配置包含需要重新启动会话的变更。");
            config.Engine.ReloadJson(next.RoutingJson);
            _status = _status with { Revision = _status.Revision + 1 };
        }
        finally { _gate.Release(); }
    }

    // 与会话释放互斥，探测期间仍可读取内存状态。一次最多并行探测 32 个出口。
    public async Task<string?> ProbeAsync(bool dns, CancellationToken token)
    {
        if (!await _gate.WaitAsync(0, token).ConfigureAwait(false))
            return "Busy";
        try
        {
            if (_disposed || _status is not { State: ForwardingState.Running, Configuration: { } config, Proxies: { } monitor })
                return "NotRunning";
            var server = dns ? config.Engine.Dns.Server : null;
            if (dns && server is null)
                return "DnsNotConfigured";
            var proxies = config.Engine.Proxies;
            if (proxies.Count > NetworkReports.Limit)
                return "TooManyProxies";
            var results = await Task.WhenAll(proxies.Select(proxy => monitor.ProbeAsync(proxy, server, token)))
                .ConfigureAwait(false);
            return results.All(ok => ok) ? null : "ProbeFailed";
        }
        finally { _gate.Release(); }
    }

    private async Task ObserveAsync(IForwardingSession active)
    {
        await active.Completion.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (active != _session)
                return;
            Exception failure = active.Completion.Exception?.GetBaseException()
                ?? new IOException("转发会话意外结束。");
            try { await CloseAsync().ConfigureAwait(false); }
            catch { return; } // CloseAsync 已记录故障。
            _status = _status with { State = ForwardingState.Faulted, Error = failure };
        }
        finally { _gate.Release(); }
    }

    public Task StopAsync() => StopAsync(dispose: false);

    public void CancelStartup()
    {
        lock (_sync) _starting?.Cancel();
    }

    private async Task StopAsync(bool dispose)
    {
        CancelStartup();
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            _disposed |= dispose;
            if (_session is not null)
                await CloseAsync().ConfigureAwait(false);
        }
        finally { _gate.Release(); }
    }

    private async Task CloseAsync()
    {
        var active = _session!;
        _session = null;
        _status = _status with { State = ForwardingState.Stopping, Configuration = null };
        try
        {
            await active.DisposeAsync().ConfigureAwait(false);
            _status = _status with { State = ForwardingState.Stopped, Adapter = null };
        }
        catch (Exception error)
        {
            _status = _status with { State = ForwardingState.Faulted, Error = error };
            throw;
        }
    }

    public ValueTask DisposeAsync() => new(StopAsync(dispose: true));
}
