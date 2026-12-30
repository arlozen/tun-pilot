using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace TunPilot.Network;

internal sealed class WindowsTunNetwork : ITunNetwork
{
    private const int ErrorNotFound = 1168;
    private const int RouteProtocolNetMgmt = 3;

    public IReadOnlySet<IPNetwork> ReadRoutes() => ReadRows(AddressFamily.Unspecified)
        .Select(row => new IPNetwork(row.Destination.ToAddress(), row.PrefixLength)).ToHashSet();

    internal static IEnumerable<RouteRow> ReadRows(AddressFamily family)
    {
        Check(GetIpForwardTable2((ushort)family, out var table), nameof(GetIpForwardTable2));
        try
        {
            // MIB_IPFORWARD_TABLE2 在 NumEntries 后填充到首行的 8 字节边界。
            int count = Marshal.ReadInt32(table);
            for (int i = 0; i < count; i++)
                yield return Marshal.PtrToStructure<RouteRow>(table + 8 + checked(i * Marshal.SizeOf<RouteRow>()));
        }
        finally
        {
            FreeMibTable(table);
        }
    }

    public void CreateAddress(ulong luid, TunAddress address)
    {
        InitializeUnicastIpAddressEntry(out var row);
        row.InterfaceLuid = luid;
        row.Address = SockaddrInet.From(address.Address);
        row.OnLinkPrefixLength = checked((byte)address.PrefixLength);
        Check(CreateUnicastIpAddressEntry(in row), nameof(CreateUnicastIpAddressEntry));
    }

    public DuplicateAddressDetectionState GetAddressState(ulong luid, TunAddress address)
    {
        var row = new AddressRow { InterfaceLuid = luid, Address = SockaddrInet.From(address.Address) };
        Check(GetUnicastIpAddressEntry(ref row), nameof(GetUnicastIpAddressEntry));
        if (row.OnLinkPrefixLength != address.PrefixLength || row.SkipAsSource != 0)
            throw new InvalidOperationException($"地址 {address.Address} 的前缀或源地址设置与请求不符。");
        return row.DadState;
    }

    public void DeleteAddress(ulong luid, TunAddress address)
    {
        var row = new AddressRow { InterfaceLuid = luid, Address = SockaddrInet.From(address.Address) };
        int status = GetUnicastIpAddressEntry(ref row);
        if (status == ErrorNotFound)
            return;
        Check(status, nameof(GetUnicastIpAddressEntry));
        if (row.OnLinkPrefixLength == address.PrefixLength && row.SkipAsSource == 0)
            CheckRemoval(DeleteUnicastIpAddressEntry(in row), nameof(DeleteUnicastIpAddressEntry));
    }

    public void CreateRoute(ulong luid, IPNetwork route, ushort metric)
    {
        var row = RouteKey(luid, route);
        row.Metric = metric;
        row.Protocol = RouteProtocolNetMgmt;
        row.SitePrefixLength = 0;
        row.Loopback = row.AutoconfigureAddress = row.Publish = row.Immortal = 0;
        Check(CreateIpForwardEntry2(in row), nameof(CreateIpForwardEntry2));
    }

    public void DeleteRoute(ulong luid, IPNetwork route, ushort metric)
    {
        var row = RouteKey(luid, route);
        int status = GetIpForwardEntry2(ref row);
        if (status == ErrorNotFound)
            return;
        Check(status, nameof(GetIpForwardEntry2));
        // 路由键包含 LUID、目的前缀和下一跳。保留外部已改写的路由。
        if (row.Metric == metric && row.Protocol == RouteProtocolNetMgmt)
            CheckRemoval(DeleteIpForwardEntry2(in row), nameof(DeleteIpForwardEntry2));
    }

    private static RouteRow RouteKey(ulong luid, IPNetwork route)
    {
        InitializeIpForwardEntry(out var row);
        row.InterfaceLuid = luid;
        row.Destination = SockaddrInet.From(route.BaseAddress);
        row.PrefixLength = (byte)route.PrefixLength;
        row.NextHop = SockaddrInet.From(route.BaseAddress.AddressFamily == AddressFamily.InterNetwork
            ? IPAddress.Any : IPAddress.IPv6Any);
        return row;
    }

    private static void CheckRemoval(int status, string operation)
    {
        if (status != ErrorNotFound)
            Check(status, operation);
    }

    private static void Check(int status, string operation)
    {
        if (status != 0)
            throw new Win32Exception(status, $"{operation} 失败 ({status})，{new Win32Exception(status).Message}");
    }

    // Windows SDK ws2ipdef.h 的 SOCKADDR_INET 联合体。地址按网络字节序原样复制。
    [StructLayout(LayoutKind.Explicit, Size = 28)]
    internal struct SockaddrInet
    {
        [FieldOffset(0)] private ushort _family;
        [FieldOffset(4)] private uint _ipv4;
        [FieldOffset(8)] private Ipv6Bytes _ipv6;

        [InlineArray(16)]
        private struct Ipv6Bytes
        {
            private byte _first;
        }

        internal static SockaddrInet From(IPAddress address)
        {
            var result = new SockaddrInet { _family = (ushort)address.AddressFamily };
            if (address.AddressFamily == AddressFamily.InterNetwork)
                result._ipv4 = BitConverter.ToUInt32(address.GetAddressBytes());
            else
                address.TryWriteBytes(result._ipv6, out _);
            return result;
        }

        internal readonly IPAddress ToAddress() => (AddressFamily)_family switch
        {
            AddressFamily.InterNetwork => new IPAddress(BitConverter.GetBytes(_ipv4)),
            AddressFamily.InterNetworkV6 => new IPAddress(_ipv6),
            _ => throw new InvalidDataException($"未知的 Windows 地址族 {_family}。")
        };
    }

    // netioapi.h 的 MIB_UNICASTIPADDRESS_ROW。保留未访问的字段和原生对齐。
    [StructLayout(LayoutKind.Explicit, Size = 80)]
    internal struct AddressRow
    {
        [FieldOffset(0)] internal SockaddrInet Address;
        [FieldOffset(32)] internal ulong InterfaceLuid;
        [FieldOffset(60)] internal byte OnLinkPrefixLength;
        [FieldOffset(61)] internal byte SkipAsSource;
        [FieldOffset(64)] internal DuplicateAddressDetectionState DadState;
    }

    // MIB_IPFORWARD_ROW2 的 DestinationPrefix 由 SOCKADDR_INET 和一字节前缀长度组成。
    [StructLayout(LayoutKind.Explicit, Size = 104)]
    internal struct RouteRow
    {
        [FieldOffset(0)] internal ulong InterfaceLuid;
        [FieldOffset(8)] internal uint InterfaceIndex;
        [FieldOffset(12)] internal SockaddrInet Destination;
        [FieldOffset(40)] internal byte PrefixLength;
        [FieldOffset(44)] internal SockaddrInet NextHop;
        [FieldOffset(72)] internal byte SitePrefixLength;
        [FieldOffset(84)] internal uint Metric;
        [FieldOffset(88)] internal int Protocol;
        [FieldOffset(92)] internal byte Loopback;
        [FieldOffset(93)] internal byte AutoconfigureAddress;
        [FieldOffset(94)] internal byte Publish;
        [FieldOffset(95)] internal byte Immortal;
    }

    [DllImport("iphlpapi.dll")]
    private static extern void InitializeUnicastIpAddressEntry(out AddressRow row);
    [DllImport("iphlpapi.dll")]
    private static extern int CreateUnicastIpAddressEntry(in AddressRow row);
    [DllImport("iphlpapi.dll")]
    private static extern int GetUnicastIpAddressEntry(ref AddressRow row);
    [DllImport("iphlpapi.dll")]
    private static extern int DeleteUnicastIpAddressEntry(in AddressRow row);
    [DllImport("iphlpapi.dll")]
    private static extern int GetIpForwardTable2(ushort family, out nint table);
    [DllImport("iphlpapi.dll")]
    private static extern void FreeMibTable(nint table);
    [DllImport("iphlpapi.dll")]
    private static extern void InitializeIpForwardEntry(out RouteRow row);
    [DllImport("iphlpapi.dll")]
    private static extern int CreateIpForwardEntry2(in RouteRow row);
    [DllImport("iphlpapi.dll")]
    private static extern int GetIpForwardEntry2(ref RouteRow row);
    [DllImport("iphlpapi.dll")]
    private static extern int DeleteIpForwardEntry2(in RouteRow row);
}
