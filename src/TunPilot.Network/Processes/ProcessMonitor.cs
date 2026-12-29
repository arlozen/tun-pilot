using System.ComponentModel;
using System.Threading.Channels;
using TunPilot.Core;

namespace TunPilot.Network;

public enum ProcessMonitorMode { EventsAndSnapshots, SnapshotsOnly, Stopped }

/// <summary>先订阅再扫描。单个消费者串行合并通知，周期快照修复漏报和乱序。</summary>
public sealed class ProcessMonitor : IAsyncDisposable
{
    private readonly IProcessSnapshotProvider _processes;
    private readonly Lock _updates = new();
    private readonly Channel<ProcessChange?> _changes = Channel.CreateBounded<ProcessChange?>(
        new BoundedChannelOptions(1024) { SingleReader = true });
    private readonly IDisposable? _subscription;
    private readonly ITimer _timer;
    private readonly Task _worker;
    private volatile Exception? _eventError;
    private volatile Exception? _snapshotError;
    private int _needsSync;
    private int _stopped;

    public ProcessTree Tree { get; } = new();
    public Exception? EventError => _eventError;
    public Exception? SnapshotError => _snapshotError;
    public ProcessMonitorMode Mode => Volatile.Read(ref _stopped) != 0 ? ProcessMonitorMode.Stopped :
        _subscription is null || EventError is not null ? ProcessMonitorMode.SnapshotsOnly :
        ProcessMonitorMode.EventsAndSnapshots;

    public ProcessMonitor(IProcessSnapshotProvider processes, IProcessEventSource? events = null,
        TimeSpan? refreshInterval = null, TimeProvider? clock = null)
    {
        _processes = processes ?? throw new ArgumentNullException(nameof(processes));
        var interval = refreshInterval ?? TimeSpan.FromSeconds(5);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(interval, TimeSpan.Zero);

        if (events is not null)
        {
            try
            {
                _subscription = events.Subscribe(Enqueue, OnEventFailure);
            }
            catch (Exception error) when (error is Win32Exception or UnauthorizedAccessException or IOException
                or NotSupportedException or InvalidOperationException)
            {
                _eventError = error;
            }
        }

        try
        {
            Refresh();
            _timer = (clock ?? TimeProvider.System).CreateTimer(_ => RequestRefresh(), null, interval, interval);
            _worker = Task.Run(ConsumeAsync);
        }
        catch
        {
            _subscription?.Dispose();
            throw;
        }
    }

    private void OnEventFailure(Exception error)
    {
        _eventError = error;
        RequestRefresh();
    }

    private void Enqueue(ProcessChange change)
    {
        if (!_changes.Writer.TryWrite(change))
            RequestRefresh();
    }

    private void RequestRefresh()
    {
        // 队列满时消费者仍会看到标志，无需阻塞 ETW 线程。
        if (Interlocked.Exchange(ref _needsSync, 1) == 0)
            _changes.Writer.TryWrite(null);
    }

    private async Task ConsumeAsync()
    {
        await foreach (var change in _changes.Reader.ReadAllAsync().ConfigureAwait(false))
        {
            if (Volatile.Read(ref _stopped) != 0)
                break;

            try
            {
                lock (_updates)
                {
                    if (Interlocked.Exchange(ref _needsSync, 0) != 0)
                        Refresh();
                    if (change is { } notification)
                        Apply(notification);
                }
            }
            catch (Exception error) when (error is Win32Exception or UnauthorizedAccessException or IOException)
            {
                // 保留上一份完整进程树。解析连接时还要独立核对当前进程身份。
                _snapshotError = error;
            }
        }
    }

    private void Refresh()
    {
        Tree.Synchronize(_processes.Capture());
        _snapshotError = null;
    }

    internal ProcessSnapshot? ReadActive(int processId)
    {
        ObjectDisposedException.ThrowIf(Mode == ProcessMonitorMode.Stopped, this);
        var live = _processes.Read(processId);
        if (live is null)
            return null;

        // 首条连接可能早于 ETW 通知。缺少该实例时主动校准一次，避免丢失启动器的继承关系。
        var snapshot = Tree.Find(live.Identity);
        if (snapshot is null)
        {
            lock (_updates)
            {
                if (Tree.Find(live.Identity) is null)
                    Refresh();
                snapshot = Tree.Find(live.Identity);
            }
        }
        return string.Equals(snapshot?.ProcessPath, live.ProcessPath, StringComparison.OrdinalIgnoreCase)
            ? snapshot : null;
    }

    private void Apply(ProcessChange change)
    {
        if (change.ProcessId <= 0)
            return;
        var known = Tree.FindByPid(change.ProcessId);
        if (known?.Identity.StartTime > change.TimeStamp)
            return;

        // 延迟的启动不能复活已退出实例，延迟的退出也不能删除复用了 PID 的新实例。
        var live = _processes.Read(change.ProcessId);
        if (known is not null && known.Identity != live?.Identity)
            Tree.Exit(known.Identity);
        if (change.ParentProcessId is not int parentPid || live is null ||
            live.Identity.StartTime > change.TimeStamp)
            return;

        var parent = Tree.FindByPid(parentPid);
        if (parentPid > 0 && (parent is null || _processes.Read(parentPid)?.Identity != parent.Identity))
        {
            // 可能漏掉了父进程退出及 PID 复用，不能挂接旧祖先。
            Refresh();
            return;
        }
        Tree.Start(live.Identity, processPath: live.ProcessPath,
            parent: parent?.Identity.StartTime < live.Identity.StartTime ? parent.Identity : null);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _stopped, 1) == 0)
        {
            _timer.Dispose();
            _changes.Writer.TryComplete();
            _subscription?.Dispose();
        }
        await _worker.ConfigureAwait(false);
    }
}
