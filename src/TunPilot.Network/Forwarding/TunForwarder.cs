using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using TunPilot.Core;

namespace TunPilot.Network;

public sealed record ForwardingOptions
{
    public int MaxConnections { get; init; } = 1024;
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan TcpIdleTimeout { get; init; } = TimeSpan.FromMinutes(10);
    public TimeSpan UdpIdleTimeout { get; init; } = TimeSpan.FromSeconds(60);
    public bool EnableDomainSniffing { get; init; } = true;
    public TimeSpan SniffTimeout { get; init; } = TimeSpan.FromSeconds(1);
    public int MaxSniffBytes { get; init; } = 16 * 1024;

    internal void Validate()
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxConnections);
        if (MaxSniffBytes is < 1 or > 65536)
            throw new ArgumentOutOfRangeException(nameof(MaxSniffBytes));
        foreach (var timeout in new[] { ConnectTimeout, TcpIdleTimeout, UdpIdleTimeout, SniffTimeout })
            if (timeout.TotalMilliseconds is < 1 or > int.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(timeout));
    }
}

/// <summary>独占读取一个已启动的 TUN 会话。取消后等待所有出口关闭，网卡仍归调用方所有。</summary>
public sealed class TunForwarder
{
    private readonly record struct FlowId(ProtocolType Protocol, IPAddress Local, int LocalPort, IPAddress Remote, int RemotePort);
    private sealed record Flow(ChannelWriter<TransportPacket> Writer, Task Completion);

    private readonly Func<ConnectionKey, CancellationToken, ValueTask<OutboundPlan>> _route;
    private readonly IOutboundConnector _connector;
    private readonly ForwardingOptions _options;
    private readonly Func<ConnectionKey, bool>? _canReuseDirectUdp;
    private readonly Func<ConnectionKey, IFlowObserver?>? _observe;
    private readonly Dictionary<FlowId, Flow> _flows = [];
    private readonly Lock _gate = new();
    private int _running;
    private long _direct, _proxied, _rejected, _failed, _dropped;
    private long _tlsSni, _httpHost, _sniffFallbacks;
    private volatile Exception? _lastError;

    public int ActiveConnections { get { lock (_gate) return _flows.Count; } }
    public long DirectConnections => Interlocked.Read(ref _direct);
    public long ProxiedConnections => Interlocked.Read(ref _proxied);
    public long RejectedConnections => Interlocked.Read(ref _rejected);
    public long FailedConnections => Interlocked.Read(ref _failed);
    public long DroppedPackets => Interlocked.Read(ref _dropped);
    public long TlsSniConnections => Interlocked.Read(ref _tlsSni);
    public long HttpHostConnections => Interlocked.Read(ref _httpHost);
    public long SniffFallbacks => Interlocked.Read(ref _sniffFallbacks);
    public Exception? LastError => _lastError;

    public TunForwarder(Func<ConnectionKey, CancellationToken, ValueTask<Outbound>> route,
        IOutboundConnector connector, ForwardingOptions? options = null,
        Func<ConnectionKey, bool>? canReuseDirectUdp = null, Func<ConnectionKey, IFlowObserver?>? observe = null)
        : this(async (key, token) => new OutboundPlan(await route(key, token)),
            connector, options, canReuseDirectUdp, observe)
    {
        ArgumentNullException.ThrowIfNull(route);
    }

    public TunForwarder(Func<ConnectionKey, CancellationToken, ValueTask<OutboundPlan>> route,
        IOutboundConnector connector, ForwardingOptions? options = null,
        Func<ConnectionKey, bool>? canReuseDirectUdp = null, Func<ConnectionKey, IFlowObserver?>? observe = null)
    {
        _route = route ?? throw new ArgumentNullException(nameof(route));
        _connector = connector ?? throw new ArgumentNullException(nameof(connector));
        _options = options ?? new ForwardingOptions();
        _canReuseDirectUdp = canReuseDirectUdp;
        _observe = observe;
        _options.Validate();
    }

    public Task RunAsync(WintunAdapter adapter, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        return RunAsync(adapter.ReceivePacket, adapter.SendPacket, cancellationToken, adapter.Ipv4Broadcast);
    }

    internal async Task RunAsync(Func<CancellationToken, byte[]> receive, Action<byte[]> send,
        CancellationToken cancellationToken, IPAddress? ipv4Broadcast = null)
    {
        if (Interlocked.Exchange(ref _running, 1) != 0)
            throw new InvalidOperationException("转发器已经在运行。");
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        try
        {
            // ReceivePacket 同步等待驱动，用独立线程避免占用线程池或阻塞调用方。
            await Task.Factory.StartNew(() =>
            {
                while (!stop.IsCancellationRequested)
                    Dispatch(receive(stop.Token), Write, stop.Token, ipv4Broadcast);
            }, stop.Token, TaskCreationOptions.LongRunning, TaskScheduler.Default).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            stop.Cancel();
            Task[] pending;
            lock (_gate)
                pending = _flows.Values.Select(flow => flow.Completion).ToArray();
            try { await Task.WhenAll(pending).ConfigureAwait(false); }
            finally { Volatile.Write(ref _running, 0); }
        }

        void Write(byte[] bytes)
        {
            try { send(bytes); }
            catch (Win32Exception error) when (error.NativeErrorCode == 111) // 发送环满，TCP 可重传。
            {
                Interlocked.Increment(ref _dropped);
            }
        }
    }

    private void Dispatch(byte[] bytes, Action<byte[]> send, CancellationToken stop, IPAddress? ipv4Broadcast)
    {
        if (!TransportPacket.TryRead(bytes, out var key, out var packet) || key.RemoteAddress.Equals(ipv4Broadcast))
        {
            Interlocked.Increment(ref _dropped);
            return;
        }
        var id = new FlowId(key.Protocol, key.LocalAddress, key.LocalPort, key.RemoteAddress, key.RemotePort);
        bool tcp = key.Protocol == ProtocolType.Tcp;
        lock (_gate)
        {
            if (_flows.TryGetValue(id, out var flow))
            {
                if (!flow.Writer.TryWrite(packet))
                    Interlocked.Increment(ref _dropped);
                return;
            }
            if (_flows.Count < _options.MaxConnections && (!tcp || packet.IsSyn))
            {
                var queue = Channel.CreateBounded<TransportPacket>(new BoundedChannelOptions(64)
                {
                    SingleReader = true, SingleWriter = true
                });
                var task = Task.Run(async () =>
                {
                    try { await ForwardAsync(key, packet, queue.Reader, send, stop); }
                    finally
                    {
                        lock (_gate)
                            _flows.Remove(id);
                    }
                });
                _flows.Add(id, new Flow(queue.Writer, task));
                return;
            }
        }
        Interlocked.Increment(ref _dropped);
        if (tcp && !packet.IsReset)
            send(packet.Reset(key));
    }

    private async Task ForwardAsync(ConnectionKey key, TransportPacket first, ChannelReader<TransportPacket> input,
        Action<byte[]> send, CancellationToken stop)
    {
        var target = new IPEndPoint(key.RemoteAddress, key.RemotePort);
        TcpFlow? tcp = null;
        try
        {
            while (!stop.IsCancellationRequested)
            {
                using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
                lifetime.CancelAfter(_options.ConnectTimeout);
                var plan = await _route(key, lifetime.Token);
                var outbound = plan.Fallback;
                if (key.Protocol == ProtocolType.Tcp && key.RemotePort != 53 &&
                    _options.EnableDomainSniffing && plan.ByDomain is { } byDomain)
                {
                    tcp = new TcpFlow(key, first, send, _observe?.Invoke(key));
                    var sniffed = await tcp.SniffAsync(input, lifetime, _options);
                    if (sniffed is null) // 本机已复位连接。
                        return;
                    lifetime.Token.ThrowIfCancellationRequested();
                    var (source, domain) = sniffed.Value;
                    if (domain is not null)
                    {
                        outbound = byDomain(domain);
                        if (source == SniffResult.TlsSni)
                            Interlocked.Increment(ref _tlsSni);
                        else
                            Interlocked.Increment(ref _httpHost);
                    }
                    else
                        Interlocked.Increment(ref _sniffFallbacks);
                    lifetime.CancelAfter(_options.ConnectTimeout);
                }
                if (outbound == Outbound.Reject)
                {
                    Interlocked.Increment(ref _rejected);
                    if (key.Protocol == ProtocolType.Tcp)
                        send(tcp?.Reset() ?? first.Reset(key));
                    return;
                }
                if (key.Protocol == ProtocolType.Tcp)
                {
                    using var socket = await _connector.ConnectTcpAsync(outbound, target, lifetime.Token);
                    CountOpen(outbound);
                    lifetime.CancelAfter(_options.TcpIdleTimeout);
                    tcp ??= new TcpFlow(key, first, send, _observe?.Invoke(key));
                    await tcp.RunAsync(socket, input, lifetime, _options.TcpIdleTimeout);
                    return;
                }

                var observer = _observe?.Invoke(key);
                await using var udp = await _connector.OpenUdpAsync(outbound, target, lifetime.Token);
                CountOpen(outbound);
                await udp.SendAsync(first.Payload, lifetime.Token);
                observer?.Sent(first.Payload.Span);
                lifetime.CancelAfter(_options.UdpIdleTimeout);
                var next = await RelayUdpAsync(key, udp, input, send, lifetime, outbound == Outbound.Direct, observer);
                if (next is not { Datagram: { } observation } packet)
                    return;
                // 端口被复用。先释放旧关联，再用触发重查的数据报及其实际到达时间重新分流。
                key = observation;
                first = packet;
            }
        }
        catch (Exception error)
        {
            if (stop.IsCancellationRequested)
                return;
            _lastError = error is OperationCanceledException ? new TimeoutException("连接建立或 TCP 空闲超时。", error) : error;
            Interlocked.Increment(ref _failed);
            if (key.Protocol == ProtocolType.Tcp)
            {
                try { send(tcp?.Reset() ?? first.Reset(key)); }
                catch (Exception resetError) { _lastError = resetError; }
            }
        }
    }

    private void CountOpen(Outbound outbound)
    {
        if (outbound == Outbound.Direct)
            Interlocked.Increment(ref _direct);
        else
            Interlocked.Increment(ref _proxied);
    }

    private async Task<TransportPacket?> RelayUdpAsync(ConnectionKey key, IUdpAssociation udp,
        ChannelReader<TransportPacket> input, Action<byte[]> send, CancellationTokenSource lifetime, bool direct,
        IFlowObserver? observer)
    {
        var token = lifetime.Token;
        var outgoing = input.ReadAsync(token).AsTask();
        byte[] buffer = new byte[ushort.MaxValue];
        var incoming = udp.ReceiveAsync(buffer, token).AsTask();
        try
        {
            while (!token.IsCancellationRequested)
            {
                await Task.WhenAny(outgoing, incoming);
                if (outgoing.IsCompleted)
                {
                    var packet = await outgoing;
                    if (direct && _canReuseDirectUdp?.Invoke(key) == false)
                        return packet;
                    await udp.SendAsync(packet.Payload, token);
                    observer?.Sent(packet.Payload.Span);
                    outgoing = input.ReadAsync(token).AsTask();
                }
                if (incoming.IsCompleted)
                {
                    int count = await incoming;
                    int header = key.LocalAddress.AddressFamily == AddressFamily.InterNetwork ? 28 : 48;
                    if (count <= ushort.MaxValue - header)
                    {
                        observer?.Received(buffer.AsSpan(0, count));
                        send(TransportPacket.Udp(key, buffer.AsSpan(0, count)));
                    }
                    else
                        Interlocked.Increment(ref _dropped);
                    incoming = udp.ReceiveAsync(buffer, token).AsTask();
                }
                lifetime.CancelAfter(_options.UdpIdleTimeout);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { } // 空闲回收
        finally
        {
            lifetime.Cancel();
            await Task.WhenAll(outgoing, incoming).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
        return null;
    }
}
