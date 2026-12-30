using System.ComponentModel;
using System.Runtime.ExceptionServices;
using System.Text.Json;
using TunPilot.IPC;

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
    private readonly SemaphoreSlim _commands = new(1);
    private readonly SemaphoreSlim _publication = new(1);
    private readonly RecentHistory<RuntimeEvent> _events = new();
    private volatile string? _publishError;
    private ControlServer? _server;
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

    public static async Task<ServiceRuntime> OpenAsync(string path, string? pipeName = null)
    {
        var config = RuntimeConfiguration.Load(path);
        var runtime = new ServiceRuntime(path, config.Logging, new(OwnedSession.StartAsync));
        try
        {
            await runtime.PublishAsync("Open").ConfigureAwait(false);
            if (config.AutoStart)
            {
                await runtime._controller.StartAsync(config).ConfigureAwait(false);
                await runtime.PublishAsync("AutoStart").ConfigureAwait(false);
            }
            if (pipeName is not null)
                runtime._server = new(runtime, pipeName);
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
        var (status, failure) = await RunAsync(command, CancellationToken.None).ConfigureAwait(false);
        if (failure is not null)
            ExceptionDispatchInfo.Throw(failure);
        return JsonSerializer.Serialize(status);
    }

    internal async Task<ControlResponse> HandleAsync(ControlRequest request, CancellationToken stop)
    {
        try
        {
            if (request.Command is nameof(ControlCommand.ProxyTest) or nameof(ControlCommand.DnsTest))
            {
                var error = await _controller.ProbeAsync(request.Command == nameof(ControlCommand.DnsTest), stop)
                    .ConfigureAwait(false);
                return Inspect(request) with { Error = error };
            }
            if (request.Command is nameof(ControlCommand.Status) or nameof(ControlCommand.Logs)
                or nameof(ControlCommand.Routes) or nameof(ControlCommand.Diagnostics) or nameof(ControlCommand.Validate)
                or nameof(ControlCommand.Policy) or nameof(ControlCommand.ProxyStatus) or nameof(ControlCommand.DnsStatus)
                or nameof(ControlCommand.NetworkDiagnostics))
                return Inspect(request);
            var command = Enum.Parse<RuntimeCommand>(request.Command);
            var (status, failure) = await RunAsync(command, stop).ConfigureAwait(false);
            return new(ControlProtocol.Version, request.RequestId, ErrorCode(failure), status);
        }
        catch (Exception error)
        {
            lock (_output)
                return new(ControlProtocol.Version, request.RequestId, ErrorCode(error), Snapshot(_controller.Status, !_closed))
                {
                    PublishError = _publishError
                };
        }
    }

    // 读配置、应用和发布结果按同一顺序执行。停止仍能中断正在进行的启动。
    private async Task<(RuntimeStatus Status, Exception? Failure)> RunAsync(RuntimeCommand command, CancellationToken stop)
    {
        if (command == RuntimeCommand.Stop)
            _controller.CancelStartup();
        await _commands.WaitAsync(stop).ConfigureAwait(false);
        try
        {
            Exception? failure = null;
            try { await ApplyAsync(command).ConfigureAwait(false); }
            catch (Exception error) { failure = error; }
            return (await PublishAsync(command.ToString(), failure).ConfigureAwait(false), failure);
        }
        finally { _commands.Release(); }
    }

    private async Task ApplyAsync(RuntimeCommand command)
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
    }

    private async Task ReportAsync()
    {
        while (await _timer.WaitForNextTickAsync().ConfigureAwait(false))
        {
            try { await PublishAsync(null).ConfigureAwait(false); }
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
        _ => error.GetType().Name
    };

    private ControlResponse Inspect(ControlRequest request)
    {
        bool diagnostics = request.Command is nameof(ControlCommand.Diagnostics) or nameof(ControlCommand.NetworkDiagnostics);
        bool network = request.Command is nameof(ControlCommand.Policy) or nameof(ControlCommand.ProxyStatus)
            or nameof(ControlCommand.DnsStatus) or nameof(ControlCommand.ProxyTest) or nameof(ControlCommand.DnsTest)
            or nameof(ControlCommand.NetworkDiagnostics);
        bool validate = request.Command == nameof(ControlCommand.Validate);
        // 文件读取不阻塞其他客户端获取状态。
        RuntimeConfiguration? next = null;
        ConfigurationCheck? check = null;
        if (diagnostics || validate || network)
        {
            try { next = RuntimeConfiguration.Load(_path); }
            catch (Exception error)
            {
                // 只报告已知配置节，避免带出未知字段名、文件路径或配置值。
                var field = (error as JsonException)?.Path?.Split('.', '[').ElementAtOrDefault(1);
                if (field is not ("version" or "autoStart" or "tun" or "forwarding" or "trustedDnsServers" or "logging" or "routing"))
                    field = null;
                check = new(false, ErrorCode(error), field, null, 0, 0, 0, 0, false, null);
            }
        }
        lock (_output)
        {
            var status = _controller.Status;
            var monitor = status.Monitor;
            if (next is not null)
                check = CheckConfiguration(next, status);
            var report = network ? NetworkReports.Create(status, next) : null;
            string? failure = validate || network && !diagnostics && report is null ? check?.Error : null;
            return new(ControlProtocol.Version, request.RequestId, failure, Snapshot(status, !_closed))
            {
                Network = report,
                Configuration = check,
                Monitor = diagnostics && monitor is not null ?
                    new(monitor.Mode.ToString(), ErrorCode(monitor.EventError), ErrorCode(monitor.SnapshotError)) : null,
                Events = diagnostics || request.Command == nameof(ControlCommand.Logs) ? _events.Read() : null,
                Routes = diagnostics || request.Command == nameof(ControlCommand.Routes) ? monitor?.Routes.Read() ?? [] : null,
                PublishError = _publishError
            };
        }
    }

    private ConfigurationCheck CheckConfiguration(RuntimeConfiguration next, ForwardingStatus status)
    {
        string action = next.Logging != _logging ? "RestartHost" : status.State switch
        {
            ForwardingState.Starting or ForwardingState.Stopping => "Wait",
            ForwardingState.Running => status.Configuration!.CanReload(next) ? "Reload" : "Restart",
            _ => "Start"
        };
        string dns = next.TrustedDnsServers switch { null => "All", [] => "Disabled", _ => "Trusted" };
        return new(true, null, null, action, next.Network.Addresses.Count, next.Network.Routes.Count,
            next.Network.ExcludedRoutes.Count, next.Engine.Proxies.Count, next.Forwarding.EnableDomainSniffing, dns);
    }

    private RuntimeStatus Snapshot(ForwardingStatus status, bool running)
    {
        var f = status.Forwarder;
        var (tcp, udp) = f?.ActiveByProtocol ?? (0, 0);
        return new(DateTimeOffset.UtcNow, Environment.ProcessId, _created, running, status.State.ToString(),
            status.Revision, status.StartedAt, status.Adapter, tcp, udp, status.Dns?.AssociatedAddresses ?? 0,
            f is null ? null : new(
                f.DirectConnections, f.ProxiedConnections, f.RejectedConnections, f.FailedConnections,
                f.UploadedBytes, f.DownloadedBytes, f.TlsSniConnections, f.HttpHostConnections,
                f.SniffFallbacks, f.LastProxyAttempt, f.DroppedPackets, f.FilteredPackets,
                f.QueueFullDrops, f.ConnectionLimitDrops, f.UnmatchedTcpDrops,
                f.SendRingDrops, f.OversizedDrops, ErrorCode(f.LastError)),
            ErrorCode(status.Error), _lastCommand, _commandNumber, _commandError);
    }

    private (RuntimeStatus Snapshot, RuntimeEvent? Entry) Capture(string? action, Exception? error)
    {
        lock (_output)
        {
            ObjectDisposedException.ThrowIf(_closed, this);
            var status = _controller.Status;
            if (status.Error is not null && status.Error != _lastFault)
                action ??= "Fault";
            if (action is not null)
            {
                _commandNumber++;
                _lastCommand = action;
                _commandError = ErrorCode(error);
            }
            var snapshot = Snapshot(status, action != "Close");
            RuntimeEvent? entry = null;
            if (action is not null)
            {
                entry = new(snapshot.Timestamp, action, snapshot.State, snapshot.Revision, ErrorCode(error ?? status.Error));
                _events.Add(entry);
                _lastFault = status.Error;
            }
            _closed = action == "Close";
            return (snapshot, entry);
        }
    }

    // 写文件按快照顺序串行执行。锁定文件时，IPC 仍能读取内存状态。
    private async Task<RuntimeStatus> PublishAsync(string? action, Exception? error = null)
    {
        await _publication.WaitAsync().ConfigureAwait(false);
        try
        {
            var (snapshot, entry) = Capture(action, error);
            await ReplaceStatusAsync(_path + ".status.json", JsonSerializer.Serialize(snapshot)).ConfigureAwait(false);
            if (entry is not null)
            {
                string log = _path + ".log";
                var line = JsonSerializer.Serialize(entry) + Environment.NewLine;
                if (File.Exists(log) && new FileInfo(log).Length + System.Text.Encoding.UTF8.GetByteCount(line) > _logging.MaxBytes)
                    File.Move(log, log + ".1", overwrite: true);
                File.AppendAllText(log, line);
            }
            _publishError = null;
            return snapshot;
        }
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
        {
            _publishError = ErrorCode(failure);
            throw;
        }
        finally { _publication.Release(); }
    }

    // Windows 读者和杀毒软件可能短暂阻止原子替换。只重试文件操作，不重复执行控制命令。
    private static async Task ReplaceStatusAsync(string file, string json)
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
                await Task.Delay(20 << attempt).ConfigureAwait(false);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _timer.Dispose();
        var draining = _server?.DisposeAsync() ?? ValueTask.CompletedTask;
        try { await _controller.DisposeAsync().ConfigureAwait(false); }
        finally
        {
            await draining.ConfigureAwait(false);
            await _reporting.ConfigureAwait(false);
            await PublishAsync("Close").ConfigureAwait(false);
        }
    }
}
