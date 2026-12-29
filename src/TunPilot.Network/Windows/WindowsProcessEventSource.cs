using System.Runtime.Versioning;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace TunPilot.Network;

/// <summary>仅实时消费本会话的进程通知，不写入 ETL，不接管已有会话。</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsProcessEventSource : IProcessEventSource
{
    public IDisposable Subscribe(Action<ProcessChange> onChange, Action<Exception> onFailure)
    {
        var session = new TraceEventSession($"TunPilot-Processes-{Guid.NewGuid:N}",
            TraceEventSessionOptions.Create | TraceEventSessionOptions.NoRestartOnCreate);
        try
        {
            session.EnableKernelProvider(KernelTraceEventParser.Keywords.Process);
            var source = session.Source;
            source.Kernel.ProcessStart += data =>
                onChange(new ProcessChange(data.ProcessID, data.TimeStamp.ToUniversalTime(), data.ParentID));
            source.Kernel.ProcessStop += data =>
                onChange(new ProcessChange(data.ProcessID, data.TimeStamp.ToUniversalTime(), null));
            return new Subscription(session, source.Process, onFailure);
        }
        catch (Exception error)
        {
            session.Dispose();
            throw new InvalidOperationException("无法启用 ETW 进程事件，继续使用快照。", error);
        }
    }

    private sealed class Subscription : IDisposable
    {
        private readonly TraceEventSession _session;
        private readonly Task _reader;
        private int _stopped;

        public Subscription(TraceEventSession session, Func<bool> process, Action<Exception> onFailure)
        {
            _session = session;
            _reader = Task.Factory.StartNew(() =>
            {
                try
                {
                    process();
                    if (Volatile.Read(ref _stopped) == 0)
                        onFailure(new IOException("ETW 进程事件会话已结束。"));
                }
                catch (Exception error)
                {
                    if (Volatile.Read(ref _stopped) == 0)
                        onFailure(error);
                }
                finally
                {
                    session.Dispose();
                }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _stopped, 1) == 0)
                _session.Dispose();
            _reader.GetAwaiter().GetResult();
        }
    }
}
