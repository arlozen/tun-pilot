using System.Diagnostics.CodeAnalysis;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace TunPilot.Network;

/// <summary>管理一个 Wintun 网卡及会话。只有显式调用 ConfigureNetwork 才会应用网络配置。</summary>
public sealed class WintunAdapter : IDisposable, IAsyncDisposable
{
    private static readonly Lock Creation = new();
    private readonly AdapterHandle _adapter;
    private readonly IWintunApi _api;
    private readonly TunNetworkChanges _network = new();

    public string Name { get; }
    public ulong Luid { get; }
    public bool IsOwner { get; }

    internal System.Net.IPAddress? Ipv4Broadcast
    {
        get { lock (_adapter) return _network.Ipv4Broadcast; }
    }

    /// <summary>是否还有本会话创建、尚未撤销的网络配置。部分恢复失败时也为 true。</summary>
    public bool HasNetworkChanges
    {
        get
        {
            lock (_adapter)
                return !_adapter.IsClosed && _network.HasChanges;
        }
    }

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

    /// <summary>服务强退后，系统可能保留已断开的临时接口。此时使用独立名称，不操作旧设备。</summary>
    [SupportedOSPlatform("windows")]
    public static WintunAdapter CreateForSession(string name)
    {
        ValidateName(name);
        var prior = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(item =>
            string.Equals(item.Name, name, StringComparison.OrdinalIgnoreCase));
        if (prior is not null && IsInactiveTunnel(prior.Description, prior.OperationalStatus,
            prior.GetIPProperties().UnicastAddresses.Count))
            name = $"TunPilot-{Guid.NewGuid():N}";
        return Create(name);
    }

    internal static bool IsInactiveTunnel(string description, OperationalStatus state, int addresses) =>
        state == OperationalStatus.Down && addresses == 0 &&
        (description == "TunPilot Tunnel" || description.StartsWith("TunPilot Tunnel #", StringComparison.Ordinal));

    /// <summary>仅打开已有网卡。释放此句柄不会移除网卡，也不会延长创建者的生命周期。</summary>
    [SupportedOSPlatform("windows")]
    public static WintunAdapter Open(string name) => new(name, create: false);

    public static void ValidateName(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        // IPExport.h 的 MAX_ADAPTER_NAME 包括末尾的 NUL。
        if (name.Length >= 128 || name != name.Trim() || name.Any(char.IsControl))
            throw new ArgumentException("网卡名最多 127 个字符，不能含控制字符或首尾空格。", nameof(name));
    }

    internal WintunAdapter(string name, bool create, IWintunApi? api = null)
    {
        ValidateName(name);
        Name = name;
        IsOwner = create;
        api ??= WintunNative.Instance;
        _api = api;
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
            if (_network.HasChanges)
                throw new InvalidOperationException("请先恢复上次会话的网络配置。");

            _adapter.StartSession(ringCapacity);
        }
    }

    /// <summary>仅在拥有临时网卡的活动会话上配置网络。失败或取消时撤销已完成的步骤。</summary>
    [SupportedOSPlatform("windows")]
    public void ConfigureNetwork(TunNetworkConfiguration configuration, CancellationToken cancellationToken = default) =>
        ConfigureNetwork(configuration, new WindowsTunNetwork(), cancellationToken);

    internal void ConfigureNetwork(TunNetworkConfiguration configuration, ITunNetwork network,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        cancellationToken.ThrowIfCancellationRequested();
        var snapshot = configuration.Snapshot();
        lock (_adapter)
        {
            EnsureSession();
            if (!IsOwner)
                throw new InvalidOperationException("只能配置本句柄创建的临时网卡。");
            if (_network.HasChanges)
                throw new InvalidOperationException("请先恢复当前网络配置。");
            _network.Apply(Luid, network, snapshot, cancellationToken);
        }
    }

    /// <summary>恢复网络配置并保留会话。可重复调用，失败时可重试剩余项。</summary>
    public void RestoreNetwork()
    {
        lock (_adapter)
        {
            if (!_adapter.IsClosed)
                _network.Restore();
        }
    }

    public void StopSession()
    {
        lock (_adapter)
        {
            try { RestoreNetwork(); }
            finally { _adapter.StopSession(); }
        }
    }

    /// <summary>读取 Windows 发往隧道的一个原始 IP 包。队列为空时立即返回 false。</summary>
    public bool TryReceivePacket([NotNullWhen(true)] out byte[]? packet)
    {
        lock (_adapter)
        {
            EnsureSession();
            packet = _adapter.Receive();
            return packet is not null;
        }
    }

    /// <summary>等待并读取一个原始 IP 包。取消、停止或释放都会唤醒等待者。</summary>
    public byte[] ReceivePacket(CancellationToken cancellationToken = default)
    {
        ReadWait? wait = null;
        bool notified = false;
        while (true)
        {
            lock (_adapter)
            {
                if (notified && wait is not null && wait == _adapter.Wait)
                    wait.WakeOtherReaders();
                cancellationToken.ThrowIfCancellationRequested();
                EnsureSession();
                if (wait is not null && wait != _adapter.Wait)
                    throw new InvalidOperationException("等待数据包的会话已结束。");
                if (_adapter.Receive() is { } packet)
                    return packet;
                wait = _adapter.BeginWait();
            }
            // 不持有网卡锁等待，允许其他线程发包或停止会话。事件唤醒后需重新检查队列。
            notified = wait.WaitForPacket(cancellationToken);
        }
    }

    /// <summary>将一个完整的 IP 包作为入站流量写入 Windows。调用方负责校验和。</summary>
    public void SendPacket(byte[] packet)
    {
        ArgumentNullException.ThrowIfNull(packet);
        if (packet.Length is 0 or > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(packet));
        if (!IpPacket.TryParse(packet, out _))
            throw new ArgumentException("需要一个结构完整的 IPv4 或 IPv6 包。", nameof(packet));

        lock (_adapter)
        {
            EnsureSession();
            _adapter.Send(packet);
        }
    }

    private void EnsureSession()
    {
        ObjectDisposedException.ThrowIf(_adapter.IsClosed, this);
        if (_adapter.Session == 0)
            throw new InvalidOperationException("该网卡句柄没有活动会话。");
    }

    public void Dispose()
    {
        lock (_adapter)
        {
            try { RestoreNetwork(); }
            finally { _adapter.Dispose(); }
        }
    }

    /// <summary>关闭自有网卡后，等到 Windows 释放接口名称，供同名会话立即重启。</summary>
    public async ValueTask DisposeAsync()
    {
        Dispose();
        if (!IsOwner)
            return;

        // 关闭创建句柄和系统枚举中移除接口不同步。不能删除或接管仍然同名的设备。
        var started = Environment.TickCount64;
        while (_api.IsNameInUse(Name))
        {
            if (Environment.TickCount64 - started >= 10000)
                throw new TimeoutException("释放网卡后接口名称仍被占用。");
            await Task.Delay(100).ConfigureAwait(false);
        }
    }

    // 用一个 SafeHandle 管理两项关联资源，确保即使遗忘 Dispose 也先结束会话再关闭网卡。
    private sealed class AdapterHandle(IWintunApi api) : SafeHandle(0, true)
    {
        public override bool IsInvalid => handle == 0;
        internal nint Session { get; private set; }
        internal ReadWait? Wait { get; private set; }

        internal void Create(string name) => SetHandle(api.CreateAdapter(name));
        internal void Open(string name) => SetHandle(api.OpenAdapter(name));
        internal ulong GetLuid() => api.GetAdapterLuid(handle);
        internal void StartSession(int capacity) => Session = api.StartSession(handle, capacity);

        internal byte[]? Receive()
        {
            nint buffer = api.ReceivePacket(Session, out uint size);
            if (buffer == 0)
                return null;
            try
            {
                if (size is 0 or > ushort.MaxValue)
                    throw new InvalidDataException($"Wintun 返回了无效的包长度 {size}。");
                byte[] packet = GC.AllocateUninitializedArray<byte>((int)size);
                Marshal.Copy(buffer, packet, 0, packet.Length);
                return packet;
            }
            finally
            {
                api.ReleaseReceivePacket(Session, buffer);
            }
        }

        internal ReadWait BeginWait()
        {
            Wait ??= new ReadWait(api.GetReadWaitEvent(Session));
            Wait.Register();
            return Wait;
        }

        internal void Send(byte[] packet)
        {
            nint buffer = api.AllocateSendPacket(Session, packet.Length);
            Marshal.Copy(packet, 0, buffer, packet.Length);
            api.SendPacket(Session, buffer);
        }

        internal void StopSession()
        {
            if (Session == 0)
                return;
            Wait?.Dispose();
            Wait = null;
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

    // 先让所有 WaitAny 退出，再允许 Wintun 销毁所借用的事件。每次重启使用新的等待对象，
    // 即使原生会话句柄被复用，旧等待者也无法从新会话取包。
    private sealed class ReadWait(WaitHandle ready) : IDisposable
    {
        private readonly ManualResetEvent _retry = new(false);
        private readonly CountdownEvent _pending = new(1);

        internal void Register()
        {
            // 持有网卡锁且刚确认队列为空。
            _retry.Reset();
            _pending.AddCount();
        }

        internal void WakeOtherReaders()
        {
            // 多个包可能共用一次驱动通知。与 Register 在同一把锁下检查等待者，避免丢失唤醒。
            if (_pending.CurrentCount > 1)
                _retry.Set();
        }

        internal bool WaitForPacket(CancellationToken cancellationToken)
        {
            try
            {
                return WaitHandle.WaitAny([_retry, cancellationToken.WaitHandle, ready]) == 2;
            }
            finally
            {
                _pending.Signal();
            }
        }

        public void Dispose()
        {
            _retry.Set();
            _pending.Signal();
            _pending.Wait();
            ready.Dispose();
            _retry.Dispose();
            _pending.Dispose();
        }
    }
}
