using TunPilot.IPC;

namespace TunPilot.Service;

internal static class NetworkReports
{
    internal const int Limit = 32;

    internal static NetworkReport? Create(ForwardingStatus status, RuntimeConfiguration? file)
    {
        var active = status.Configuration;
        var engine = (active ?? file)?.Engine;
        if (engine is null)
            return null;

        var forwarder = active is null ? null : status.Forwarder;
        var routes = active is null ? null : status.Monitor?.Routes;
        var proxies = engine.Proxies;
        var reports = proxies.Take(Limit).Select((proxy, index) =>
        {
            var sample = status.Proxies?.Read(proxy) ?? new ProxySample();
            ProtocolFlags? declared = proxy.Capabilities is { } c ? new(c.Tcp4, c.Udp4, c.Tcp6, c.Udp6) : null;
            return new ProxyReport(index, declared, new(sample.Tcp4, sample.Udp4, sample.Tcp6, sample.Udp6),
                sample.State, sample.Operation, sample.CheckedAt, sample.LastSuccess, sample.Milliseconds,
                sample.Failures, sample.ConsecutiveFailures, sample.Error);
        }).ToArray();
        return new(active is null ? "File" : "Session", engine.Dns.Mode,
            forwarder?.ConvertedDnsQueries ?? 0, forwarder?.FailedDnsQueries ?? 0,
            forwarder?.ProxyDnsTcpConnections ?? 0, routes?.CapabilityDenied ?? 0, routes?.UdpDenied ?? 0,
            routes?.Ipv6Denied ?? 0, proxies.Count, reports);
    }
}
