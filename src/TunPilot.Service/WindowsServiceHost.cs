using System.ServiceProcess;
using TunPilot.IPC;

namespace TunPilot.Service;

/// <summary>Windows 服务存活与流量接管相互独立，服务停止或系统关机时等待恢复。</summary>
internal sealed class WindowsServiceHost : ServiceBase
{
    private readonly string _path;
    private ServiceRuntime? _runtime;

    private WindowsServiceHost(string path)
    {
        _path = path;
        ServiceName = "TunPilot";
        CanShutdown = true;
    }

    public static int RunService(string path)
    {
        using var host = new WindowsServiceHost(path);
        Run(host);
        return host.ExitCode;
    }

    protected override void OnStart(string[] args)
    {
        RequestAdditionalTime(TimeSpan.FromSeconds(60));
        _runtime = ServiceRuntime.OpenAsync(_path, ControlProtocol.PipeName).GetAwaiter().GetResult();
    }

    protected override void OnCustomCommand(int command)
    {
        var runtime = Volatile.Read(ref _runtime);
        if (runtime is null || !Enum.IsDefined((RuntimeCommand)command))
            return;

        try { runtime.ExecuteAsync((RuntimeCommand)command).GetAwaiter().GetResult(); }
        catch (Exception error)
        {
            // 失败的控制请求不能导致常驻进程退出。配置路径和流量信息不写入事件日志。
            try { EventLog.WriteEntry($"TunPilot command {command} failed ({error.GetType().Name})."); }
            catch (Exception) { /* 状态文件和本地事件日志仍可用。 */ }
        }
    }

    protected override void OnStop()
    {
        RequestAdditionalTime(TimeSpan.FromSeconds(60));
        CloseRuntime();
    }

    protected override void OnShutdown() => CloseRuntime();

    private void CloseRuntime()
    {
        var runtime = Interlocked.Exchange(ref _runtime, null);
        if (runtime is null)
            return;
        try { runtime.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
        catch (Exception)
        {
            // 服务已经完成清理尝试，不让服务管理器误报进程仍在运行。
            ExitCode = 1;
        }
    }
}
