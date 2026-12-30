using System.Net;

namespace TunPilot.Network;

// 只在临时网卡上增加路由。用前缀差集保留上游的原路径，避免在其他接口上增加需要恢复的主机路由。
internal static class TunRoutePlan
{
    internal static IReadOnlyList<IPNetwork> Build(TunNetworkConfiguration configuration,
        IReadOnlySet<IPNetwork> existing)
    {
        var connected = configuration.Addresses.Select(address => address.ConnectedNetwork()).ToHashSet();
        foreach (var subnet in connected)
        {
            if (existing.Any(route => route.PrefixLength != 0 && Overlaps(route, subnet)))
                throw new InvalidOperationException($"网卡直连网段 {subnet} 与已有路由重叠。");
        }

        var routes = configuration.Routes;
        var exclusions = configuration.ExcludedRoutes;
        foreach (var excluded in exclusions)
        {
            if (!routes.Any(route => Covers(route, excluded)) || connected.Any(subnet => Overlaps(subnet, excluded)))
                throw new ArgumentException($"绕行网段 {excluded} 必须位于接管范围内，且不可覆盖网卡直连网段。");
        }

        var result = new List<IPNetwork>();
        for (int i = 0; i < routes.Count; i++)
        {
            var route = routes[i];
            if (!connected.Any(subnet => SameFamily(subnet, route)))
                throw new ArgumentException($"路由 {route} 缺少同地址族的网卡地址。");
            if (connected.Any(subnet => Covers(subnet, route)) || routes.Take(i).Any(other => Overlaps(other, route)))
                throw new ArgumentException($"路由 {route} 已由直连网段覆盖或与其他接管网段重叠。");

            // /0 拆成两条 /1，让系统的默认路由及其跃点数保持原样。
            if (route.PrefixLength == 0)
            {
                var (left, right) = Split(route);
                Add(left, requested: true);
                Add(right, requested: true);
            }
            else
                Add(route, requested: true);
        }
        return result;

        void Add(IPNetwork prefix, bool requested)
        {
            if (exclusions.Any(excluded => Covers(excluded, prefix)))
                return;

            // 拆分到已有的更具体路由边界就停止，继续细分会夺走该路由原本优先匹配的流量。
            if (existing.Contains(prefix) || connected.Contains(prefix))
            {
                if (requested)
                    throw new InvalidOperationException($"接管网段 {prefix} 已有同前缀路由。");
                return;
            }
            if (exclusions.Any(excluded => Covers(prefix, excluded)))
            {
                var (left, right) = Split(prefix);
                Add(left, requested: false);
                Add(right, requested: false);
                return;
            }

            if (result.Count == 4096)
                throw new ArgumentException("拆分后超过 4096 条路由，请合并接管或绕行网段。");
            result.Add(prefix);
        }
    }

    private static bool SameFamily(IPNetwork a, IPNetwork b) =>
        a.BaseAddress.AddressFamily == b.BaseAddress.AddressFamily;

    private static bool Covers(IPNetwork outer, IPNetwork inner) =>
        SameFamily(outer, inner) && outer.PrefixLength <= inner.PrefixLength && outer.Contains(inner.BaseAddress);

    private static bool Overlaps(IPNetwork a, IPNetwork b) => Covers(a, b) || Covers(b, a);

    private static (IPNetwork Left, IPNetwork Right) Split(IPNetwork network)
    {
        int bit = network.PrefixLength;
        byte[] high = network.BaseAddress.GetAddressBytes();
        high[bit / 8] |= (byte)(0x80 >> (bit % 8));
        return (new IPNetwork(network.BaseAddress, bit + 1), new IPNetwork(new IPAddress(high), bit + 1));
    }
}
