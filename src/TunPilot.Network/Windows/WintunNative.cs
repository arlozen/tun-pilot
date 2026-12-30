using System.ComponentModel;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace TunPilot.Network;

internal interface IWintunApi
{
    bool IsNameInUse(string name);
    bool IsInactiveTunnel(string name);
    nint CreateAdapter(string name);
    nint OpenAdapter(string name);
    ulong GetAdapterLuid(nint adapter);
    nint StartSession(nint adapter, int capacity);
    WaitHandle GetReadWaitEvent(nint session);
    nint ReceivePacket(nint session, out uint size);
    void ReleaseReceivePacket(nint session, nint packet);
    nint AllocateSendPacket(nint session, int size);
    void SendPacket(nint session, nint packet);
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
    private readonly Allocate _start;
    private readonly GetEvent _getReadWaitEvent;
    private readonly Receive _receive;
    private readonly CommitPacket _releaseReceive;
    private readonly Allocate _allocateSend;
    private readonly CommitPacket _send;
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
            _start = Resolve<Allocate>("WintunStartSession");
            _getReadWaitEvent = Resolve<GetEvent>("WintunGetReadWaitEvent");
            _receive = Resolve<Receive>("WintunReceivePacket");
            _releaseReceive = Resolve<CommitPacket>("WintunReleaseReceivePacket");
            _allocateSend = Resolve<Allocate>("WintunAllocateSendPacket");
            _send = Resolve<CommitPacket>("WintunSendPacket");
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

    public bool IsInactiveTunnel(string name)
    {
        var prior = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(item =>
            string.Equals(item.Name, name, StringComparison.OrdinalIgnoreCase));
        return prior is not null && WintunAdapter.IsInactiveTunnel(prior.Description, prior.OperationalStatus,
            prior.GetIPProperties().UnicastAddresses.Count);
    }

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

    public WaitHandle GetReadWaitEvent(nint session) =>
        new BorrowedEvent(CheckHandle(_getReadWaitEvent(session), "WintunGetReadWaitEvent"));

    public nint ReceivePacket(nint session, out uint size)
    {
        const int ErrorNoMoreItems = 259;
        nint packet = _receive(session, out size);
        if (packet == 0 && Marshal.GetLastPInvokeError() == ErrorNoMoreItems)
            return 0;
        return CheckHandle(packet, "WintunReceivePacket");
    }

    public void ReleaseReceivePacket(nint session, nint packet) => _releaseReceive(session, packet);

    public nint AllocateSendPacket(nint session, int size) =>
        CheckHandle(_allocateSend(session, (uint)size), "WintunAllocateSendPacket");

    public void SendPacket(nint session, nint packet) => _send(session, packet);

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
    private delegate nint Allocate(nint handle, uint size);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate nint GetEvent(nint session);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate nint Receive(nint session, out uint size);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void CommitPacket(nint session, nint packet);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void Release(nint handle);

    // 事件由 WintunEndSession 关闭。这里只释放托管包装器。
    private sealed class BorrowedEvent : WaitHandle
    {
        internal BorrowedEvent(nint handle) => SafeWaitHandle = new SafeWaitHandle(handle, ownsHandle: false);
    }
}
