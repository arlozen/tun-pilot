using System.Text;
using System.Text.Json;
using TunPilot.IPC;

namespace TunPilot.Cli;

internal static class Program
{
    private const string Help = """
        TunPilot.Cli <command> [--json]
          status        查询当前状态和流量计数
          watch         每秒查询状态，按 Ctrl+C 结束
          start         按服务配置启动转发
          stop          停止转发并恢复网络，保留服务进程
          restart       校验后重新启动转发
          reload        热重载分流规则
          validate      检查服务配置和应用方式
          logs          查看最近 32 条服务事件
          routes        查看最近 32 条分流决策
          diagnostics   汇总状态、配置、进程监视、事件和分流决策
        """;

    public static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = new UTF8Encoding(false);
        using var stop = new CancellationTokenSource();
        void Cancel(object? sender, ConsoleCancelEventArgs e)
        {
            e.Cancel = true;
            stop.Cancel();
        }
        Console.CancelKeyPress += Cancel;
        try { return await RunAsync(args, new ControlClient().SendAsync, Console.Out, Console.Error, stop.Token); }
        finally { Console.CancelKeyPress -= Cancel; }
    }

    internal static async Task<int> RunAsync(string[] args,
        Func<ControlCommand, CancellationToken, Task<ControlResponse>> send,
        TextWriter output, TextWriter error, CancellationToken stop)
    {
        if (args is ["--help" or "-h" or "help"])
        {
            output.WriteLine(Help);
            return 0;
        }
        bool json = args.Contains("--json");
        bool watch = args.Length != 0 && args[0].Equals("watch", StringComparison.OrdinalIgnoreCase);
        var command = ControlCommand.Status;
        if (args is not ([_] or [_, "--json"]) || !watch &&
            (!Enum.TryParse(args[0], true, out command) || !Enum.IsDefined(command) ||
                !command.ToString().Equals(args[0], StringComparison.OrdinalIgnoreCase)))
            return Fail(2, "InvalidArguments", Help);

        try
        {
            do
            {
                var response = await send(command, stop);
                if (json)
                    output.WriteLine(JsonSerializer.Serialize(response));
                else
                    Print(response, output, error);
                if (response.Error is not null)
                    return 1;
                if (!watch)
                    return 0;
                await Task.Delay(TimeSpan.FromSeconds(1), stop);
            } while (true);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            return watch ? 0 : Fail(130, "Cancelled", "已取消等待。已发送的命令可能仍在执行，请查询 status。");
        }
        catch (UnauthorizedAccessException)
        {
            return Fail(4, "AccessDenied", "拒绝访问。控制 Windows 服务需要以管理员身份运行。");
        }
        catch (InvalidDataException)
        {
            return Fail(5, "InvalidResponse", "无效的 IPC 响应。请核对服务端与客户端的版本。");
        }
        catch (Exception failure) when (failure is TimeoutException or IOException)
        {
            return Fail(3, failure is TimeoutException ? "Timeout" : "Disconnected",
                "无法连接或未收到完整响应。请确认服务或控制台正在运行，重试控制命令前先查询 status。");
        }

        int Fail(int code, string reason, string message)
        {
            if (json)
                output.WriteLine(JsonSerializer.Serialize(new { Error = reason }));
            else
                error.WriteLine(message);
            return code;
        }
    }

    private static void Print(ControlResponse response, TextWriter output, TextWriter error)
    {
        if (response.Error is { } failure)
            error.WriteLine($"命令失败  {failure}  请用 diagnostics 检查会话与配置。");
        if (response.PublishError is { } publish)
            error.WriteLine($"状态或日志写入失败  {publish}  请核对文件权限、占用和磁盘空间。");
        if (response.Status is { } s)
        {
            output.WriteLine($"{s.Timestamp:O}  {s.State}  PID {s.Process}  修订 {s.Revision}  网卡 {s.Adapter ?? "-"}");
            output.WriteLine($"最近命令 #{s.CommandNumber} {s.LastCommand}  命令错误 {s.CommandError ?? "-"}  会话错误 {s.Error ?? "-"}");
            if (s.Traffic is { } t)
            {
                output.WriteLine($"活动 TCP {s.ActiveTcp}  UDP {s.ActiveUdp}  DNS 关联 {s.DnsAddresses}  上传 {t.UploadedBytes} B  下载 {t.DownloadedBytes} B");
                output.WriteLine($"DIRECT {t.DirectConnections}  SOCKS5 {t.ProxiedConnections}  REJECT {t.RejectedConnections}  失败 {t.FailedConnections}  最近代理 {t.LastProxyAttempt ?? "-"}  最近错误 {t.LastError ?? "-"}");
                output.WriteLine($"SNI {t.TlsSniConnections}  Host {t.HttpHostConnections}  回退 {t.SniffFallbacks}  丢包 {t.DroppedPackets}（过滤 {t.FilteredPackets}、排队 {t.QueueFullDrops}、连接上限 {t.ConnectionLimitDrops}、TCP 未匹配 {t.UnmatchedTcpDrops}、发送环 {t.SendRingDrops}、超长 {t.OversizedDrops}）");
            }
        }
        if (response.Configuration is { } c)
            output.WriteLine(c.Valid ?
                $"文件配置有效  应用方式 {c.ApplyWith}  地址 {c.Addresses}  路由 {c.Routes}  排除 {c.ExcludedRoutes}  代理 {c.Proxies}  DNS {c.DnsMode}  嗅探 {c.DomainSniffing}" :
                $"文件配置无效  {c.Error}  配置节 {c.Field ?? "-"}");
        if (response.Monitor is { } m)
            output.WriteLine($"进程监视 {m.Mode}  事件错误 {m.EventError ?? "-"}  快照错误 {m.SnapshotError ?? "-"}");
        if (response.Events is { } events)
        {
            output.WriteLine($"近期事件（{events.Length}）");
            foreach (var e in events)
                output.WriteLine($"  {e.Timestamp:O}  {e.Action}  {e.State}  修订 {e.Revision}  {e.Error ?? "-"}");
        }
        if (response.Routes is { } routes)
        {
            output.WriteLine($"近期分流（{routes.Length}）");
            foreach (var r in routes)
                output.WriteLine($"  {r.Timestamp:O}  {r.Protocol}/{r.DestinationPort}  {r.Owner}  {r.DomainSource}  {r.Source}[{r.RuleIndex}] {r.RuleType} → {r.Outbound}");
        }
    }
}
