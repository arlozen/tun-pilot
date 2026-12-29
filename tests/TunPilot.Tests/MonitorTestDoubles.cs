using TunPilot.Network;

namespace TunPilot.Tests;

internal sealed class ProcessStub(params ProcessRecord[] records) : IProcessSnapshotProvider
{
    public volatile ProcessRecord[] Records = records;
    public Exception? CaptureError { get; set; }
    public Exception? ReadError { get; set; }
    public int Captures { get; private set; }
    public Action? DuringCapture { get; set; }

    public IReadOnlyList<ProcessRecord> Capture()
    {
        Captures++;
        if (CaptureError is not null)
            throw CaptureError;
        var snapshot = Records;
        DuringCapture?.Invoke();
        return snapshot;
    }

    public ProcessRecord? Read(int processId) => ReadError is not null ? throw ReadError :
        Records.SingleOrDefault(record => record.Identity.ProcessId == processId);
}

internal sealed class TestClock : TimeProvider, ITimer
{
    private TimerCallback? _callback;
    private object? _state;
    public bool Disposed { get; private set; }
    public long Ticks { get; set; }
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    public override long GetTimestamp() => Ticks;

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        _callback = callback;
        _state = state;
        return this;
    }

    public void Tick() => _callback!(_state);
    public bool Change(TimeSpan dueTime, TimeSpan period) => throw new NotSupportedException();
    public void Dispose() => Disposed = true;
    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }
}
