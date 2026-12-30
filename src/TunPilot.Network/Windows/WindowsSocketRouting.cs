using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using static TunPilot.Network.WindowsTunNetwork;

namespace TunPilot.Network;

public static class WindowsSocketRouting
{
    /// <summary>在 Connect 前绑定非本隧道的接口和源地址，无可用路径时拒绝连接。</summary>
    [SupportedOSPlatform("windows")]
    public static void BindOutsideTunnel(WintunAdapter tunnel, Socket socket, IPEndPoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(tunnel);
        ArgumentNullException.ThrowIfNull(socket);
        ArgumentNullException.ThrowIfNull(endpoint);
        var target = endpoint.Address;
        if (target.IsIPv4MappedToIPv6 || target.IsIPv6LinkLocal || target.IsIPv6Multicast
            || target.Equals(IPAddress.Any) || target.Equals(IPAddress.IPv6Any)
            || target.AddressFamily == AddressFamily.InterNetwork && target.GetAddressBytes()[0] >= 224)
            throw new SocketException((int)SocketError.AddressNotAvailable);

        var destination = SockaddrInet.From(target);
        if (GetBestRoute2(0, 0, 0, in destination, 0, out var row, out var source) != 0 ||
            row.InterfaceLuid == tunnel.Luid)
        {
            var best = Choose(Candidates(tunnel.Luid, target), tunnel.Luid)
                ?? throw new SocketException((int)SocketError.NetworkUnreachable);
            row = best.Route;
            source = best.Source;
        }

        if (row.InterfaceIndex == 0 || row.InterfaceLuid == 0 || row.InterfaceLuid == tunnel.Luid)
            throw new SocketException((int)SocketError.NetworkUnreachable);
        // ws2ipdef.h 的 IP_UNICAST_IF 要求网络字节序，IPV6_UNICAST_IF 要求主机字节序。
        const SocketOptionName unicastInterface = (SocketOptionName)31;
        int index = (int)row.InterfaceIndex;
        bool ipv4 = target.AddressFamily == AddressFamily.InterNetwork;
        socket.SetSocketOption(ipv4 ? SocketOptionLevel.IP : SocketOptionLevel.IPv6, unicastInterface,
            ipv4 ? IPAddress.HostToNetworkOrder(index) : index);
        socket.Bind(new IPEndPoint(source.ToAddress(), 0));
    }

    internal sealed class Candidate(RouteRow route, SockaddrInet source, uint interfaceMetric)
    {
        internal RouteRow Route { get; } = route;
        internal SockaddrInet Source { get; } = source;
        internal uint InterfaceMetric { get; } = interfaceMetric;
    }

    internal static Candidate? Choose(IEnumerable<Candidate> candidates, ulong tunnelLuid) =>
        candidates.Where(item => item.Route.InterfaceLuid != tunnelLuid && item.Route.InterfaceIndex != 0)
            .OrderByDescending(item => item.Route.PrefixLength)
            .ThenBy(item => (ulong)item.Route.Metric + item.InterfaceMetric)
            .ThenBy(item => item.Route.InterfaceIndex)
            .FirstOrDefault();

    private static IEnumerable<Candidate> Candidates(ulong tunnelLuid, IPAddress target)
    {
        // 只有系统首选路由被本次接管覆盖时，才逐接口请 Windows 重新选择路由与源地址。
        var destination = SockaddrInet.From(target);
        var checkedInterfaces = new HashSet<uint>();
        foreach (var route in ReadRows(target.AddressFamily))
        {
            if (route.InterfaceLuid == tunnelLuid || route.InterfaceIndex == 0 ||
                !new IPNetwork(route.Destination.ToAddress(), route.PrefixLength).Contains(target) ||
                !checkedInterfaces.Add(route.InterfaceIndex))
                continue;
            if (GetBestRoute2(0, route.InterfaceIndex, 0, in destination, 0, out var best, out var source) != 0
                || best.InterfaceLuid != route.InterfaceLuid)
                continue;
            var info = new InterfaceRow { Family = (ushort)target.AddressFamily, InterfaceLuid = best.InterfaceLuid };
            if (GetIpInterfaceEntry(ref info) == 0 && info.Connected != 0)
                yield return new Candidate(best, source, info.Metric);
        }
    }

    // netioapi.h 的 MIB_IPINTERFACE_ROW。保留 ZoneIndices[ScopeLevelCount] 等未访问字段的布局。
    [StructLayout(LayoutKind.Explicit, Size = 168)]
    private struct InterfaceRow
    {
        [FieldOffset(0)] internal ushort Family;
        [FieldOffset(8)] internal ulong InterfaceLuid;
        [FieldOffset(148)] internal uint Metric;
        [FieldOffset(156)] internal byte Connected;
    }

    [DllImport("iphlpapi.dll")]
    private static extern int GetIpInterfaceEntry(ref InterfaceRow row);

    [DllImport("iphlpapi.dll")]
    private static extern int GetBestRoute2(nint interfaceLuid, uint interfaceIndex, nint sourceAddress,
        in SockaddrInet destination, uint options, out RouteRow route, out SockaddrInet source);
}
