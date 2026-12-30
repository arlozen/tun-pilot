using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using TunPilot.Core;

namespace TunPilot.Network;

/// <summary>按首次观测时间隔离端口复用。缓存只保存已核实的进程身份，不缓存分流决策。</summary>
public sealed class ConnectionOwnerResolver : IConnectionOwnerResolver
{
    private readonly IConnectionTableProvider _tables;
    private readonly ProcessMonitor _monitor;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _lifetime;
    private readonly Lock _gate = new();
    private readonly Dictionary<ConnectionKey, (ProcessIdentity Identity, long Timestamp)> _cache = [];

    public ConnectionOwnerResolver(IConnectionTableProvider tables, ProcessMonitor monitor,
        TimeSpan? cacheLifetime = null, TimeProvider? clock = null)
    {
        _tables = tables ?? throw new ArgumentNullException(nameof(tables));
        _monitor = monitor ?? throw new ArgumentNullException(nameof(monitor));
        _clock = clock ?? TimeProvider.System;
        _lifetime = cacheLifetime ?? TimeSpan.FromMilliseconds(250);
        ArgumentOutOfRangeException.ThrowIfLessThan(_lifetime, TimeSpan.Zero);
    }

    public ValueTask<ConnectionOwnerResult> ResolveAsync(ConnectionKey connection,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(_monitor.Mode == ProcessMonitorMode.Stopped, _monitor);
        try
        {
            return ValueTask.FromResult(Resolve(connection, cancellationToken));
        }
        catch (Exception error) when (error is UnauthorizedAccessException or Win32Exception { NativeErrorCode: 5 })
        {
            return ValueTask.FromResult(new ConnectionOwnerResult(connection, ConnectionOwnerStatus.AccessDenied,
                "权限不足，无法确认连接归属。"));
        }
        catch (Exception error) when (error is NotSupportedException or Win32Exception { NativeErrorCode: 50 })
        {
            return ValueTask.FromResult(new ConnectionOwnerResult(connection, ConnectionOwnerStatus.Unsupported,
                "当前平台不支持此查询。"));
        }
        catch (Exception error) when (error is Win32Exception or IOException or InvalidDataException)
        {
            return ValueTask.FromResult(new ConnectionOwnerResult(connection, ConnectionOwnerStatus.QueryFailed,
                "读取系统连接表或进程信息失败。"));
        }
    }

    private ConnectionOwnerResult Resolve(ConnectionKey key, CancellationToken cancellationToken)
    {
        ConnectionOwnerResult Unknown(ConnectionOwnerStatus status, string reason) => new(key, status, reason);
        ConnectionOwnerResult Found(ProcessSnapshot process) => new(key, ConnectionOwnerStatus.Resolved,
            key.Protocol == ProtocolType.Tcp ? "已确认 TCP 连接所属进程。" : "已确认 UDP 端点的唯一绑定进程。", process);

        // 地址未知时不能只选出通配绑定而忽略其他网卡上的同端口候选。
        if (key.LocalAddress.Equals(IPAddress.Any) || key.LocalAddress.Equals(IPAddress.IPv6Any))
            return Unknown(ConnectionOwnerStatus.NotFound, "缺少实际本地地址。");

        var cached = FindCached(key);
        if (cached is not null)
        {
            var current = _monitor.ReadActive(cached.ProcessId);
            cancellationToken.ThrowIfCancellationRequested();
            if (current?.Identity == cached)
                return Found(current);
            lock (_gate)
                _cache.Remove(key);
            return current is null
                ? Unknown(ConnectionOwnerStatus.ProcessExited, "缓存中的进程已退出或不可确认。")
                : Unknown(ConnectionOwnerStatus.IdentityMismatch, "缓存中的 PID 已被复用。");
        }

        var rows = _tables.Read(key.Protocol, key.LocalAddress.AddressFamily, key.LocalPort);
        cancellationToken.ThrowIfCancellationRequested();
        ConnectionRow? match = null;
        foreach (var row in rows)
        {
            if (!Matches(key, row))
                continue;
            // 通配地址和具体地址必须一起检查，不能靠表中顺序决定 UDP 归属。
            if (match is not null)
                return Unknown(ConnectionOwnerStatus.Ambiguous, "有多个匹配的连接或绑定端点。");
            match = row;
        }

        if (match is null || match.ProcessId <= 0)
            return Unknown(ConnectionOwnerStatus.NotFound, "未找到唯一有效的进程编号。");
        if (match.BoundAt is not { } bound || bound > key.ObservedAt)
            return Unknown(ConnectionOwnerStatus.IdentityMismatch, "绑定时间缺失或晚于首次观测。");

        var process = _monitor.ReadActive(match.ProcessId);
        if (process is null)
            return Unknown(ConnectionOwnerStatus.ProcessExited, "进程已退出或与当前快照不符。");
        if (process.Identity.StartTime > bound)
            return Unknown(ConnectionOwnerStatus.IdentityMismatch, "进程创建时间晚于端点绑定时间。");

        cancellationToken.ThrowIfCancellationRequested();
        if (_lifetime > TimeSpan.Zero)
        {
            lock (_gate)
            {
                if (_cache.Count >= 4096)
                    _cache.Clear();
                _cache[key] = (process.Identity, _clock.GetTimestamp());
            }
        }
        return Found(process);
    }

    private ProcessIdentity? FindCached(ConnectionKey key)
    {
        lock (_gate)
        {
            if (!_cache.TryGetValue(key, out var cached))
                return null;
            if (_clock.GetElapsedTime(cached.Timestamp) < _lifetime)
                return cached.Identity;
            _cache.Remove(key);
            return null;
        }
    }

    /// <summary>复用已核实的 UDP 直连前重新检查绑定，不使用进程身份缓存。</summary>
    public bool CanReuseUdpBinding(ConnectionKey original)
    {
        ArgumentNullException.ThrowIfNull(original);
        if (original.Protocol != ProtocolType.Udp)
            throw new ArgumentException("需要 UDP 连接。", nameof(original));
        var rows = _tables.Read(original.Protocol, original.LocalAddress.AddressFamily, original.LocalPort);
        bool found = false;
        foreach (var row in rows)
        {
            if (!Matches(original, row))
                continue;
            if (found || row.ProcessId <= 0 || row.BoundAt is not { } bound || bound > original.ObservedAt)
                return false;
            found = true;
        }
        return found;
    }

    private static bool Matches(ConnectionKey key, ConnectionRow row)
    {
        if (row.LocalPort != key.LocalPort || key.LocalAddress.AddressFamily != row.LocalAddress.AddressFamily)
            return false;
        if (key.Protocol == ProtocolType.Tcp)
            return row.LocalAddress.Equals(key.LocalAddress) && key.RemoteAddress.Equals(row.RemoteAddress)
                && key.RemotePort == row.RemotePort;

        return row.LocalAddress.Equals(key.LocalAddress) || row.LocalAddress.Equals(IPAddress.Any)
            || row.LocalAddress.Equals(IPAddress.IPv6Any);
    }
}
