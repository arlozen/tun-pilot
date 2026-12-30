using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TunPilot.Network;

/// <summary>网卡本地地址及其直连前缀长度。Address 保留主机位。</summary>
public sealed record TunAddress(IPAddress Address, int PrefixLength)
{
    internal IPNetwork ConnectedNetwork()
    {
        ArgumentNullException.ThrowIfNull(Address);
        byte[] bytes = Address.GetAddressBytes();
        if (PrefixLength < 1 || PrefixLength > bytes.Length * 8)
            throw new ArgumentOutOfRangeException(nameof(PrefixLength));

        if (IPAddress.IsLoopback(Address) || Address.Equals(IPAddress.IPv6Any) ||
            Address.IsIPv6LinkLocal || Address.IsIPv6Multicast || Address.IsIPv4MappedToIPv6 ||
            Address.AddressFamily == AddressFamily.InterNetworkV6 && Address.ScopeId != 0)
            throw new ArgumentException("需要无作用域的单播地址。", nameof(Address));

        if (bytes.Length == 4)
        {
            uint hostMask = ~(uint.MaxValue << (32 - PrefixLength));
            uint host = BinaryPrimitives.ReadUInt32BigEndian(bytes) & hostMask;
            if (bytes[0] is 0 or >= 224 || bytes is [169, 254, ..] ||
                PrefixLength < 31 && (host == 0 || host == hostMask))
                throw new ArgumentException("需要有效的 IPv4 单播主机地址。", nameof(Address));
        }

        for (int bit = PrefixLength; bit < bytes.Length * 8; bit++)
            bytes[bit / 8] &= (byte)~(0x80 >> (bit % 8));
        return new IPNetwork(new IPAddress(bytes), PrefixLength);
    }
}

/// <summary>显式应用于一个 Wintun 会话的临时网络配置。</summary>
public sealed class TunNetworkConfiguration
{
    /// <summary>至少指定一个地址，每个地址族最多一个。</summary>
    public required IReadOnlyList<TunAddress> Addresses { get; init; }

    /// <summary>需要引入隧道的目的网段。/0 表示接管该地址族的默认流量。</summary>
    public IReadOnlyList<IPNetwork> Routes { get; init; } = [];

    /// <summary>从接管范围中排除的网段，可使用 /32 或 /128 排除代理上游。</summary>
    public IReadOnlyList<IPNetwork> ExcludedRoutes { get; init; } = [];

    /// <summary>新增路由的跃点数，不包含接口跃点数。</summary>
    public ushort RouteMetric { get; init; } = 1;

    /// <summary>只校验地址与路由之间的关系。应用时另行检查当前系统路由。</summary>
    public void Validate() => TunRoutePlan.Build(Snapshot(), new HashSet<IPNetwork>());

    internal TunNetworkConfiguration Snapshot()
    {
        ArgumentNullException.ThrowIfNull(Addresses);
        ArgumentNullException.ThrowIfNull(Routes);
        ArgumentNullException.ThrowIfNull(ExcludedRoutes);
        var addresses = new List<TunAddress>();
        foreach (var address in Addresses)
        {
            ArgumentNullException.ThrowIfNull(address);
            address.ConnectedNetwork();
            if (addresses.Any(item => item.Address.AddressFamily == address.Address.AddressFamily))
                throw new ArgumentException("每个地址族只能配置一个地址。", nameof(Addresses));
            // IPAddress 的作用域和 IPv4 值可修改。恢复时必须使用应用时的地址。
            addresses.Add(new TunAddress(new IPAddress(address.Address.GetAddressBytes()), address.PrefixLength));
        }
        if (addresses.Count == 0)
            throw new ArgumentException("至少需要一个网卡地址。", nameof(Addresses));
        return new TunNetworkConfiguration
        {
            Addresses = addresses,
            Routes = Routes.Select(CopyPrefix).ToArray(),
            ExcludedRoutes = ExcludedRoutes.Select(CopyPrefix).ToArray(),
            RouteMetric = RouteMetric
        };
    }

    private static IPNetwork CopyPrefix(IPNetwork prefix)
    {
        IPAddress address = prefix.BaseAddress;
        if (address.IsIPv4MappedToIPv6 || address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0)
            throw new ArgumentException("路由前缀不能带作用域或使用 IPv4 映射地址。", nameof(prefix));
        return new IPNetwork(new IPAddress(address.GetAddressBytes()), prefix.PrefixLength);
    }
}
