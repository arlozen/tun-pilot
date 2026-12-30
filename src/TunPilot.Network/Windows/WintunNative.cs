using System.ComponentModel;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace TunPilot.Network;

internal interface IWintunApi
{
    bool IsNameInUse(string name);
    nint CreateAdapter(string name);
    nint OpenAdapter(string name);
    ulong GetAdapterLuid(nint adapter);
    nint StartSession(nint adapter, int capacity);
    void EndSession(nint session);
    void CloseAdapter(nint adapter);
}

internal sealed class WintunNative : IWintunApi
{
    private static readonly Lock Gate = new();
    private static WintunNative? _instance;

    internal static WintunNative Instance
    {
        get
        {
            if (!OperatingSystem.IsWindows())
                throw new PlatformNotSupportedException("Wintun 仅支持 Windows。");
            lock (Gate)
                return _instance ??= new WintunNative();
        }
    }

    private readonly Create _create;
    private readonly Open _open;
    private readonly GetLuid _getLuid;
    private readonly Start _start;
    private readonly Release _end;
    private readonly Release _close;

    private WintunNative()
    {
        // 只加载应用目录中的 DLL。先解析全部导出，避免得到句柄后才发现缺少释放函数。
        // 成功后模块保留到进程结束，SafeHandle 在终结器线程上也可安全调用释放函数。
        nint module = NativeLibrary.Load(Path.Combine(AppContext.BaseDirectory, "wintun.dll"));
        try
        {
            _create = Resolve<Create>("WintunCreateAdapter");
            _open = Resolve<Open>("WintunOpenAdapter");
            _getLuid = Resolve<GetLuid>("WintunGetAdapterLUID");
            _start = Resolve<Start>("WintunStartSession");
            _end = Resolve<Release>("WintunEndSession");
            _close = Resolve<Release>("WintunCloseAdapter");
        }
        catch
        {
            NativeLibrary.Free(module);
            throw;
        }

        T Resolve<T>(string name) where T : Delegate =>
            Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(module, name));
    }

    public bool IsNameInUse(string name) => NetworkInterface.GetAllNetworkInterfaces()
        .Any(network => string.Equals(network.Name, name, StringComparison.OrdinalIgnoreCase));

    public nint CreateAdapter(string name) =>
        CheckHandle(_create(name, "TunPilot", 0), "WintunCreateAdapter");

    public nint OpenAdapter(string name) => CheckHandle(_open(name), "WintunOpenAdapter");

    public ulong GetAdapterLuid(nint adapter)
    {
        _getLuid(adapter, out ulong luid);
        return luid;
    }

    public nint StartSession(nint adapter, int capacity) =>
        CheckHandle(_start(adapter, (uint)capacity), "WintunStartSession");

    public void EndSession(nint session) => _end(session);
    public void CloseAdapter(nint adapter) => _close(adapter);

    private static nint CheckHandle(nint handle, string operation)
    {
        if (handle != 0)
            return handle;
        int error = Marshal.GetLastPInvokeError();
        throw new Win32Exception(error, $"{operation} 失败 ({error})，{new Win32Exception(error).Message}");
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode, SetLastError = true)]
    private delegate nint Create(string name, string tunnelType, nint requestedGuid);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode, SetLastError = true)]
    private delegate nint Open(string name);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void GetLuid(nint adapter, out ulong luid);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate nint Start(nint adapter, uint capacity);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void Release(nint handle);
}
