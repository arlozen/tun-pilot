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
            uint hostMask = uint.MaxValue >> PrefixLength;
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

    internal TunAddress[] CopyAddresses()
    {
        ArgumentNullException.ThrowIfNull(Addresses);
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
        return addresses.ToArray();
    }
}
