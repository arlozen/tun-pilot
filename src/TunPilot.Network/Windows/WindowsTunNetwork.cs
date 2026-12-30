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

    [DllImport("iphlpapi.dll")]
    private static extern void InitializeUnicastIpAddressEntry(out AddressRow row);
    [DllImport("iphlpapi.dll")]
    private static extern int CreateUnicastIpAddressEntry(in AddressRow row);
    [DllImport("iphlpapi.dll")]
    private static extern int GetUnicastIpAddressEntry(ref AddressRow row);
    [DllImport("iphlpapi.dll")]
    private static extern int DeleteUnicastIpAddressEntry(in AddressRow row);
}
