using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;

namespace TunPilot.Network;

internal interface ITunNetwork
{
    IReadOnlySet<IPNetwork> ReadRoutes();
    void CreateAddress(ulong luid, TunAddress address);
    DuplicateAddressDetectionState GetAddressState(ulong luid, TunAddress address);
    void DeleteAddress(ulong luid, TunAddress address);
    void CreateRoute(ulong luid, IPNetwork route, ushort metric);
    void DeleteRoute(ulong luid, IPNetwork route, ushort metric);
}

// 和会话共用网卡锁。每次原生创建成功后立即登记撤销操作，失败时只重试未清理的项。
internal sealed class TunNetworkChanges
{
    private readonly List<Action> _undo = [];

    internal bool HasChanges => _undo.Count > 0;
    internal IPAddress? Ipv4Broadcast { get; private set; }

    internal void Apply(ulong luid, ITunNetwork network, TunNetworkConfiguration configuration, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var routes = TunRoutePlan.Build(configuration, network.ReadRoutes());
        var addresses = configuration.Addresses;
        ushort metric = configuration.RouteMetric;
        _undo.EnsureCapacity(addresses.Count + routes.Count);
        try
        {
            foreach (var address in addresses)
            {
                token.ThrowIfCancellationRequested();
                network.CreateAddress(luid, address);
                _undo.Add(() => network.DeleteAddress(luid, address));
                // /31 两端均可用，/32 是主机地址。其它 IPv4 直连前缀的全 1 主机位表示子网广播。
                byte[] bytes = address.Address.GetAddressBytes();
                if (bytes.Length == 4 && address.PrefixLength < 31)
                {
                    uint hostBits = uint.MaxValue >> address.PrefixLength;
                    BinaryPrimitives.WriteUInt32BigEndian(bytes, BinaryPrimitives.ReadUInt32BigEndian(bytes) | hostBits);
                    Ipv4Broadcast = new IPAddress(bytes);
                }
            }

            // 等待 Windows 完成重复地址检测。两个地址族共用同一个超时窗口。
            var elapsed = Stopwatch.StartNew();
            foreach (var address in addresses)
            {
                while (true)
                {
                    token.ThrowIfCancellationRequested();
                    var state = network.GetAddressState(luid, address);
                    if (state == DuplicateAddressDetectionState.Preferred)
                        break;
                    if (state != DuplicateAddressDetectionState.Tentative)
                        throw new InvalidOperationException($"网卡地址 {address.Address} 不可用（{state}）。");
                    if (elapsed.Elapsed >= TimeSpan.FromSeconds(10))
                        throw new TimeoutException($"等待网卡地址 {address.Address} 就绪超时。");
                    token.WaitHandle.WaitOne(50);
                }
            }
            foreach (var route in routes)
            {
                token.ThrowIfCancellationRequested();
                network.CreateRoute(luid, route, metric);
                _undo.Add(() => network.DeleteRoute(luid, route, metric));
            }
            token.ThrowIfCancellationRequested();
        }
        catch (Exception error)
        {
            try { Restore(); }
            catch (AggregateException cleanup)
            {
                throw new AggregateException("应用网络配置失败，恢复时也出现错误。", [error, .. cleanup.InnerExceptions]);
            }
            throw;
        }
    }

    internal void Restore()
    {
        List<Exception>? errors = null;
        for (int i = _undo.Count - 1; i >= 0; i--)
        {
            try
            {
                _undo[i]();
                _undo.RemoveAt(i);
            }
            catch (Exception error)
            {
                (errors ??= []).Add(error);
            }
        }
        if (!HasChanges)
            Ipv4Broadcast = null;
        if (errors is not null)
            throw new AggregateException("未能完全恢复网卡配置。", errors);
    }
}
