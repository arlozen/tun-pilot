using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace TunPilot.Network;

/// <summary>管理一个 Wintun 网卡句柄及其会话。不会添加地址、路由或读取流量。</summary>
public sealed class WintunAdapter : IDisposable
{
    private static readonly Lock Creation = new();
    private readonly AdapterHandle _adapter;

    public string Name { get; }
    public ulong Luid { get; }
    public bool IsOwner { get; }

    public bool IsSessionActive
    {
        get
        {
            lock (_adapter)
                return _adapter.Session != 0;
        }
    }

    /// <summary>创建临时网卡。释放创建句柄时由 Wintun 移除该网卡。</summary>
    [SupportedOSPlatform("windows")]
    public static WintunAdapter Create(string name) => new(name, create: true);

    /// <summary>仅打开已有网卡。释放此句柄不会移除网卡，也不会延长创建者的生命周期。</summary>
    [SupportedOSPlatform("windows")]
    public static WintunAdapter Open(string name) => new(name, create: false);

    internal WintunAdapter(string name, bool create, IWintunApi? api = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        // IPExport.h 的 MAX_ADAPTER_NAME 包括末尾的 NUL。
        if (name.Length >= 128 || name != name.Trim() || name.Any(char.IsControl))
            throw new ArgumentException("网卡名最多 127 个字符，不能含控制字符或首尾空格。", nameof(name));

        Name = name;
        IsOwner = create;
        api ??= WintunNative.Instance;
        _adapter = new AdapterHandle(api);
        try
        {
            if (create)
            {
                // Wintun 遇到重名时可能重命名原有网卡。串行执行本进程的检查和创建。
                lock (Creation)
                {
                    if (api.IsNameInUse(name))
                        throw new InvalidOperationException($"已有名为 {name} 的网络接口。");
                    _adapter.Create(name);
                }
            }
            else
                _adapter.Open(name);

            Luid = _adapter.GetLuid();
        }
        catch
        {
            _adapter.Dispose();
            throw;
        }
    }

    /// <summary>启动一个会话。容量单位为字节，必须是 128 KiB 到 64 MiB 之间的 2 的幂。</summary>
    public void StartSession(int ringCapacity = 4 * 1024 * 1024)
    {
        lock (_adapter)
        {
            ObjectDisposedException.ThrowIf(_adapter.IsClosed, this);
            if (ringCapacity is < 0x20000 or > 0x4000000 || !int.IsPow2(ringCapacity))
                throw new ArgumentOutOfRangeException(nameof(ringCapacity));
            if (_adapter.Session != 0)
                throw new InvalidOperationException("该网卡句柄已有活动会话。");

            _adapter.StartSession(ringCapacity);
        }
    }

    public void StopSession()
    {
        lock (_adapter)
            _adapter.StopSession();
    }

    public void Dispose()
    {
        lock (_adapter)
            _adapter.Dispose();
    }

    // 用一个 SafeHandle 管理两项关联资源，确保即使遗忘 Dispose 也先结束会话再关闭网卡。
    private sealed class AdapterHandle(IWintunApi api) : SafeHandle(0, true)
    {
        public override bool IsInvalid => handle == 0;
        internal nint Session { get; private set; }

        internal void Create(string name) => SetHandle(api.CreateAdapter(name));
        internal void Open(string name) => SetHandle(api.OpenAdapter(name));
        internal ulong GetLuid() => api.GetAdapterLuid(handle);
        internal void StartSession(int capacity) => Session = api.StartSession(handle, capacity);

        internal void StopSession()
        {
            if (Session == 0)
                return;
            api.EndSession(Session);
            Session = 0;
        }

        protected override bool ReleaseHandle()
        {
            StopSession();
            api.CloseAdapter(handle);
            return true;
        }
    }
}
