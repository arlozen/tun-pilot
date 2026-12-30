using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using TunPilot.Core;
using TunPilot.Dns;
using TunPilot.Proxy;

namespace TunPilot.Service;

internal sealed record ProxySample(string State = "Unknown", string? Operation = null,
    DateTimeOffset? CheckedAt = null, DateTimeOffset? LastSuccess = null, long Milliseconds = 0,
    long Failures = 0, long ConsecutiveFailures = 0, string? Error = null,
    bool Tcp4 = false, bool Udp4 = false, bool Tcp6 = false, bool Udp6 = false);

/// <summary>只记录建连结果。诊断不改变路由，也不会因为上次失败而阻止下一次连接。</summary>
internal sealed class ProxyMonitor(OutboundConnector connector) : IOutboundConnector
{
    // 键按对象身份比较。旧规则的在途连接不能改写新规则的健康状态。
    private readonly ConditionalWeakTable<Outbound.Socks5, Entry> _entries = new();

    private sealed class Entry
    {
        internal readonly Lock Gate = new();
        internal volatile ProxySample Sample = new();
        internal int Probing;
    }

    internal ProxySample Read(Outbound.Socks5 proxy)
    {
        if (!_entries.TryGetValue(proxy, out var entry))
            return new();
        var sample = entry.Sample;
        return Volatile.Read(ref entry.Probing) == 0 ? sample : sample with { State = "Checking" };
    }

    public ValueTask<Socket> ConnectTcpAsync(Outbound outbound, IPEndPoint target, CancellationToken token) =>
        outbound is Outbound.Socks5 proxy
            ? TrackAsync(proxy, target.AddressFamily == AddressFamily.InterNetwork ? "Tcp4" : "Tcp6",
                () => connector.ConnectTcpAsync(proxy, target, token))
            : connector.ConnectTcpAsync(outbound, target, token);

    public ValueTask<IUdpAssociation> OpenUdpAsync(Outbound outbound, IPEndPoint target, CancellationToken token) =>
        outbound is Outbound.Socks5 proxy
            ? TrackAsync(proxy, target.AddressFamily == AddressFamily.InterNetwork ? "Udp4" : "Udp6",
                () => connector.OpenUdpAsync(proxy, target, token))
            : connector.OpenUdpAsync(outbound, target, token);

    internal async Task<bool> ProbeAsync(Outbound.Socks5 proxy, IPAddress? dns, CancellationToken token)
    {
        var entry = _entries.GetOrCreateValue(proxy);
        Interlocked.Increment(ref entry.Probing);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            return await TrackAsync(proxy, dns is null ? "Handshake" : "DnsTcp", async () =>
            {
                if (dns is null)
                    await connector.ProbeAsync(proxy, deadline.Token);
                else
                {
                    var answers = await new DnsResolver(connector).ResolveAsync("example.com",
                        AddressFamily.InterNetwork, new(dns, 53), proxy, tcpOnly: true, cancellationToken: deadline.Token);
                    if (answers.Count == 0)
                        throw new InvalidDataException("探测未返回 A 记录。");
                }
                return true;
            });
        }
        catch (Exception error) when (!token.IsCancellationRequested &&
            error is IOException or SocketException or InvalidDataException or OperationCanceledException or
                TimeoutException or NotSupportedException)
        {
            return false;
        }
        finally { Interlocked.Decrement(ref entry.Probing); }
    }

    private async ValueTask<T> TrackAsync<T>(Outbound.Socks5 proxy, string operation, Func<ValueTask<T>> attempt)
    {
        var entry = _entries.GetOrCreateValue(proxy);
        long start = Stopwatch.GetTimestamp();
        string? error = null;
        try { return await attempt().ConfigureAwait(false); }
        catch (Exception failure)
        {
            error = failure switch
            {
                Socks5Exception { Reply: 7 } => "CommandUnsupported",
                Socks5Exception { Reply: 8 } => "AddressUnsupported",
                Socks5Exception rejected => $"Socks5Rep{rejected.Reply:X2}",
                SocketException socket => socket.SocketErrorCode.ToString(),
                OperationCanceledException or TimeoutException => "Timeout",
                NotSupportedException => "CapabilityDenied",
                _ => failure.GetType().Name
            };
            throw;
        }
        finally
        {
            lock (entry.Gate)
            {
                var last = entry.Sample;
                var now = DateTimeOffset.UtcNow;
                bool ok = error is null;
                string state = ok ? "Available" : error is "AddressUnsupported" or "CommandUnsupported" or
                    "CapabilityDenied" || last.LastSuccess is not null && last.ConsecutiveFailures == 0
                    ? "Degraded" : "Unavailable";
                entry.Sample = new(state, operation, now, ok ? now : last.LastSuccess,
                    (long)Stopwatch.GetElapsedTime(start).TotalMilliseconds, last.Failures + (ok ? 0 : 1),
                    ok ? 0 : last.ConsecutiveFailures + 1, error,
                    last.Tcp4 || ok && operation == "Tcp4", last.Udp4 || ok && operation == "Udp4",
                    last.Tcp6 || ok && operation == "Tcp6", last.Udp6 || ok && operation == "Udp6");
            }
        }
    }
}
