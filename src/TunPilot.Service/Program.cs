using TunPilot.IPC;

namespace TunPilot.Service;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        try
        {
            if (args is ["--validate-config", var input])
            {
                RuntimeConfiguration.Load(input);
                Console.WriteLine("配置校验通过。");
                return 0;
            }
            if (args is not ["--console" or "--service", "--config", var path] ||
                string.IsNullOrWhiteSpace(path) || args[0] == "--service" && !Path.IsPathFullyQualified(path))
            {
                Console.Error.WriteLine("TunPilot.Service --validate-config <file> | --console --config <file> | --service --config <absolute-file>");
                return 2;
            }

            using var instance = new Mutex(false, @"Global\TunPilot.Service", out bool first);
            if (!first)
                throw new InvalidOperationException("已有 TunPilot 服务或控制台正在运行。");
            if (args[0] == "--service")
                return WindowsServiceHost.RunService(path);
            return await RunConsoleAsync(Path.GetFullPath(path));
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.Message);
            return 1;
        }
    }

    private static async Task<int> RunConsoleAsync(string path)
    {
        using var stop = new CancellationTokenSource();
        void Cancel(object? sender, ConsoleCancelEventArgs e)
        {
            e.Cancel = true;
            stop.Cancel();
        }

        Console.CancelKeyPress += Cancel;
        try
        {
            await using var runtime = await ServiceRuntime.OpenAsync(path, ControlProtocol.PipeName);
            Console.WriteLine("start | stop | restart | reload | status | exit");
            Console.WriteLine(await runtime.ExecuteAsync(RuntimeCommand.Status));
            while (!stop.IsCancellationRequested)
            {
                string? line = await Task.Run(Console.ReadLine).WaitAsync(stop.Token);
                if (line is null || line.Trim().Equals("exit", StringComparison.OrdinalIgnoreCase))
                    break;
                if (!Enum.TryParse<RuntimeCommand>(line.Trim(), ignoreCase: true, out var command) ||
                    !Enum.IsDefined(command) || !command.ToString().Equals(line.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("未知命令。");
                    continue;
                }
                try { Console.WriteLine(await runtime.ExecuteAsync(command).WaitAsync(stop.Token)); }
                catch (Exception error) when (!stop.IsCancellationRequested) { Console.Error.WriteLine(error.Message); }
            }
            return 0;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return 0; }
        finally { Console.CancelKeyPress -= Cancel; }
    }
}
