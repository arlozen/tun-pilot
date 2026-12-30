using System.ComponentModel;
using System.Text.Json;

namespace TunPilot.Service;

internal enum RuntimeCommand { Start = 128, Stop, Restart, Reload, Status }

/// <summary>控制台和服务共用一套命令，显式启动或重载才读取新文件。</summary>
internal sealed class ServiceRuntime : IAsyncDisposable
{
    private readonly string _path;
    private readonly ForwardingController _controller;
    private readonly RuntimeConfiguration.LogOptions _logging;
    private readonly PeriodicTimer _timer;
    private readonly Lock _output = new();
    private readonly DateTimeOffset _created = DateTimeOffset.UtcNow;
    private readonly Task _reporting;
    private Exception? _lastFault;
    private string? _lastCommand, _commandError;
    private long _commandNumber;
    private bool _closed;

    internal ServiceRuntime(string path, RuntimeConfiguration.LogOptions logging, ForwardingController controller)
    {
        _path = path;
        _logging = logging;
        _controller = controller;
        _timer = new(TimeSpan.FromSeconds(logging.StatusIntervalSeconds));
        _reporting = ReportAsync();
    }

    public static async Task<ServiceRuntime> OpenAsync(string path)
    {
        var config = RuntimeConfiguration.Load(path);
        var runtime = new ServiceRuntime(path, config.Logging, new(OwnedSession.StartAsync));
        try
        {
            runtime.Publish("Open");
            if (config.AutoStart)
            {
                await runtime._controller.StartAsync(config).ConfigureAwait(false);
                runtime.Publish("AutoStart");
            }
            return runtime;
        }
        catch
        {
            await runtime.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async Task<string> ExecuteAsync(RuntimeCommand command)
    {
        try
        {
            switch (command)
            {
                case RuntimeCommand.Start:
                case RuntimeCommand.Restart:
                case RuntimeCommand.Reload:
                    var next = RuntimeConfiguration.Load(_path);
                    if (next.Logging != _logging)
                        throw new InvalidOperationException("日志参数变更需要重新启动服务进程。");
                    if (command == RuntimeCommand.Reload)
                        await _controller.ReloadAsync(next).ConfigureAwait(false);
                    else
                        await _controller.StartAsync(next, command == RuntimeCommand.Restart).ConfigureAwait(false);
                    break;
                case RuntimeCommand.Stop:
                    await _controller.StopAsync().ConfigureAwait(false);
                    break;
                case RuntimeCommand.Status:
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(command));
            }
            return Publish(command.ToString());
        }
        catch (Exception error)
        {
            Publish(command.ToString(), error);
            throw;
        }
    }

    private async Task ReportAsync()
    {
        while (await _timer.WaitForNextTickAsync().ConfigureAwait(false))
        {
            try { Publish(null); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                // 临时文件锁或磁盘已满时仍允许停止并恢复网络，下一个周期重试。
                Console.Error.WriteLine(ErrorCode(error));
            }
        }
    }

    private static string? ErrorCode(Exception? error) => error switch
    {
        null => null,
        Win32Exception native => $"{native.GetType().Name}({native.NativeErrorCode})",
        JsonException json => $"JsonException({json.Path})",
        _ => error.GetType().Name
    };

    private string Publish(string? action, Exception? error = null)
    {
        lock (_output)
        {
            if (_closed)
                return string.Empty;
            var status = _controller.Status;
            if (status.Error is not null && status.Error != _lastFault)
                action ??= "Fault";
            if (action is not null)
            {
                _commandNumber++;
                _lastCommand = action;
                _commandError = ErrorCode(error);
            }
            var f = status.Forwarder;
            var (tcp, udp) = f?.ActiveByProtocol ?? (0, 0);
            var now = DateTimeOffset.UtcNow;
            var json = JsonSerializer.Serialize(new
            {
                Timestamp = now, Process = Environment.ProcessId, HostStartedAt = _created,
                HostRunning = action != "Close", State = status.State.ToString(), status.Revision,
                status.StartedAt, status.Adapter, ActiveTcp = tcp, ActiveUdp = udp,
                DnsAddresses = status.Dns?.AssociatedAddresses ?? 0,
                Traffic = f is null ? null : new
                {
                    f.DirectConnections, f.ProxiedConnections, f.RejectedConnections, f.FailedConnections,
                    f.UploadedBytes, f.DownloadedBytes, f.TlsSniConnections, f.HttpHostConnections,
                    f.SniffFallbacks, f.LastProxyAttempt, f.DroppedPackets, f.FilteredPackets,
                    f.QueueFullDrops, f.ConnectionLimitDrops, f.UnmatchedTcpDrops,
                    f.SendRingDrops, f.OversizedDrops, LastError = ErrorCode(f.LastError)
                },
                Error = ErrorCode(status.Error), LastCommand = _lastCommand,
                CommandNumber = _commandNumber, CommandError = _commandError
            });
            var file = _path + ".status.json";
            ReplaceStatus(file, json);
            if (action is not null)
            {
                string log = _path + ".log";
                var line = JsonSerializer.Serialize(new
                {
                    Timestamp = now, Action = action, State = status.State.ToString(),
                    status.Revision, Error = ErrorCode(error ?? status.Error)
                }) + Environment.NewLine;
                if (File.Exists(log) && new FileInfo(log).Length + System.Text.Encoding.UTF8.GetByteCount(line) > _logging.MaxBytes)
                    File.Move(log, log + ".1", overwrite: true);
                File.AppendAllText(log, line);
                _lastFault = status.Error;
            }
            return json;
        }
    }

    // Windows 读者和杀毒软件可能短暂阻止原子替换。只重试文件操作，不重复执行控制命令。
    private static void ReplaceStatus(string file, string json)
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                File.WriteAllText(file + ".tmp", json);
                File.Move(file + ".tmp", file, overwrite: true);
                return;
            }
            catch (Exception error) when (attempt < 5 && error is IOException or UnauthorizedAccessException)
            {
                Thread.Sleep(20 << attempt);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _timer.Dispose();
        try { await _controller.DisposeAsync().ConfigureAwait(false); }
        finally
        {
            await _reporting.ConfigureAwait(false);
            lock (_output)
            {
                Publish("Close");
                _closed = true;
            }
        }
    }
}
