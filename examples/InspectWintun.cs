#:property TargetFramework=net10.0-windows
#:property PublishAot=false
#:project ../src/TunPilot.Network/TunPilot.Network.csproj

using System.ComponentModel;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Security.Principal;
using TunPilot.Network;

if (args is not ["--verify"])
{
    Console.Error.WriteLine("仅在测试虚拟机中以管理员身份运行 InspectWintun.exe --verify。首次创建网卡会安装驱动。");
    return 2;
}

using var identity = WindowsIdentity.GetCurrent();
if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
{
    Console.Error.WriteLine("验证 Wintun 需要管理员权限。");
    return 2;
}

// 仅操作本次运行随机命名的网卡。复用同一名称验证上轮已清理。
string name = $"TunPilot-Verify-{Guid.NewGuid():N}";
try
{
    for (int round = 1; round <= 2; round++)
    {
        using (var owner = WintunAdapter.Create(name))
        {
            WaitForInterface(network => network is not null, "创建");
            using (var opened = WintunAdapter.Open(name))
            {
                if (!owner.IsOwner || opened.IsOwner || owner.Luid == 0 || owner.Luid != opened.Luid)
                    throw new InvalidOperationException("打开的网卡与创建的网卡不符。");
            }
            Console.WriteLine($"[{round}] 创建并按名打开成功，LUID 一致，已释放打开句柄。");

            owner.StartSession();
            WaitForInterface(network => network?.OperationalStatus == OperationalStatus.Up, "启动会话");
            owner.StopSession();
            WaitForInterface(network => network is { OperationalStatus: not OperationalStatus.Up }, "停止会话");
            owner.StartSession(128 * 1024);
            WaitForInterface(network => network?.OperationalStatus == OperationalStatus.Up, "重启会话");
            Console.WriteLine($"[{round}] Windows 确认会话启停和重启成功。");
        }

        WaitForInterface(network => network is null, "移除");
        try
        {
            using var stale = WintunAdapter.Open(name);
            throw new InvalidOperationException("释放后仍可打开原网卡。");
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 1168) // ERROR_NOT_FOUND
        {
            Console.WriteLine($"[{round}] 已释放活动会话和网卡，再次打开返回 ERROR_NOT_FOUND。");
        }
    }
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine($"{error.GetType().Name}，{error.Message}");
    return 1;
}

void WaitForInterface(Func<NetworkInterface?, bool> matches, string operation)
{
    var elapsed = Stopwatch.StartNew();
    while (elapsed.Elapsed < TimeSpan.FromSeconds(10))
    {
        var network = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n => n.Name == name);
        if (matches(network))
            return;
        Thread.Sleep(100);
    }
    throw new TimeoutException($"Windows 未在 10 秒内确认网卡状态变更（{operation}）。");
}
