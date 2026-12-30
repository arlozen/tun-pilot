using System.Net;
using System.Net.Sockets;
using TunPilot.Core;
using TunPilot.Dns;
using TunPilot.Routing;
using Xunit;
using static TunPilot.Tests.DnsSamples;

namespace TunPilot.Tests;

public sealed class DnsFlowTests
{
    private static readonly IPAddress Server = IPAddress.Parse("192.0.2.53");

    [Fact]
    public void OnlyConfiguredServersAndDnsPortsAreObserved()
    {
        var cache = new DnsAssociationCache(trustedServers: [Server]);
        Assert.Null(cache.Observe(ProtocolType.Udp, Address, 53));
        Assert.Null(cache.Observe(ProtocolType.Tcp, Server, 853));
        Assert.Null(cache.Observe(ProtocolType.Udp, Server, 5353));
        Assert.Null(cache.Observe(ProtocolType.Icmp, Server, 53));
        Assert.NotNull(cache.Observe(ProtocolType.Tcp, Server, 53));
        Assert.NotNull(cache.Observe(ProtocolType.Udp, Server, 53));
        Assert.Null(new DnsAssociationCache(trustedServers: []).Observe(ProtocolType.Udp, Server, 53));
    }

    [Fact]
    public void ResponsesMustMatchOneOutstandingQuestionOnThisFlowBeforeTimeout()
    {
        var clock = new Clock();
        var cache = new DnsAssociationCache(clock: clock);
        var flow = cache.Observe(ProtocolType.Udp, Server, 53)!;
        var other = cache.Observe(ProtocolType.Udp, Server, 53)!;
        byte[] query = DnsMessage.CreateQuery("a.example", AddressFamily.InterNetwork, out _);
        byte[] record = Record(1, 20, Address.GetAddressBytes());
        byte[] valid = Reply(query, record);
        flow.Received(valid);
        flow.Sent(query);
        other.Received(valid);
        byte[] wrong = [.. valid];
        wrong[13] = (byte)'b';
        flow.Received(wrong);
        flow.Received(valid.AsSpan(0, valid.Length - 1));
        Assert.Null(cache.Lookup(Address));
        clock.Advance(10);
        flow.Received(valid);
        Assert.Null(cache.Lookup(Address));
        flow.Sent(query);
        flow.Received(valid);
        Assert.Equal("a.example", cache.Lookup(Address));
        clock.Advance(8);
        flow.Received(valid);
        clock.Advance(12);
        Assert.Null(cache.Lookup(Address));
    }

    [Theory]
    [InlineData(0x0200)]
    [InlineData(0x0002)]
    [InlineData(0x0003)]
    public void TruncationOrFailureDoesNotLearnAndConsumesTransaction(int flags)
    {
        var cache = new DnsAssociationCache();
        var flow = cache.Observe(ProtocolType.Udp, Server, 53)!;
        byte[] query = DnsMessage.CreateQuery("a.example", AddressFamily.InterNetwork, out _);
        byte[] valid = Reply(query, Record(1, 60, Address.GetAddressBytes()));
        byte[] error = [.. valid];
        error[2] |= (byte)(flags >> 8);
        error[3] |= (byte)flags;
        flow.Sent(query);
        flow.Received(error);
        flow.Received(valid);
        Assert.Null(cache.Lookup(Address));
    }

    [Fact]
    public void TcpReassemblesSplitLengthAndPipelinedMessagesWithReorderedAnswers()
    {
        var cache = new DnsAssociationCache();
        var flow = cache.Observe(ProtocolType.Tcp, Server, 53)!;
        byte[] first = DnsMessage.CreateQuery("a.example", AddressFamily.InterNetwork, out _);
        byte[] second = DnsMessage.CreateQuery("b.example", AddressFamily.InterNetworkV6, out _);
        second[0] = (byte)~first[0];
        byte[] requests = [0, 0, .. Frame(first), .. Frame(second)];
        foreach (byte value in requests)
            flow.Sent([value]);
        byte[] replies = [.. Frame(Reply(second, Record(28, 10, Address6.GetAddressBytes()))),
            .. Frame(Reply(first, Record(1, 15, Address.GetAddressBytes())))];
        flow.Received(replies.AsSpan(0, 1));
        flow.Received(replies.AsSpan(1, 17));
        Assert.Null(cache.Lookup(Address6));
        flow.Received(replies.AsSpan(18, replies.Length - 19));
        Assert.Equal("b.example", cache.Lookup(Address6));
        Assert.Null(cache.Lookup(Address));
        flow.Received(replies.AsSpan(^1));
        Assert.Equal("a.example", cache.Lookup(Address));
    }

    [Fact]
    public void AssociationFeedsExistingPriorityAndFallsBackToIpForSharedAddress()
    {
        var engine = RoutingEngine.FromJson("""
            {
              "directApps": [{"type":"PROCESS-NAME","value":"allowed.exe"}],
              "outbounds": [{"name":"LAB","type":"socks5","host":"192.0.2.2","port":1080}],
              "rules": [
                {"type":"DOMAIN","value":"api.example","outbound":"REJECT"},
                {"type":"DOMAIN-SUFFIX","value":"example","outbound":"LAB"},
                {"type":"IP-CIDR","value":"198.51.100.0/24","outbound":"REJECT"},
                {"type":"MATCH","outbound":"LAB"}
              ]
            }
            """);
        var cache = new DnsAssociationCache();
        var flow = cache.Observe(ProtocolType.Udp, Server, 53)!;
        void Learn(string domain, IPAddress address)
        {
            byte[] query = DnsMessage.CreateQuery(domain, address.AddressFamily, out _);
            flow.Sent(query);
            flow.Received(Reply(query, Record(address.Equals(Address) ? (byte)1 : (byte)28, 30, address.GetAddressBytes())));
        }
        RoutingDecision Route(IPAddress address, string? app = null) =>
            engine.Route(new ConnectionMetadata(ProtocolType.Tcp, 443, address, cache.Lookup(address), app));

        Assert.Equal("IP-CIDR", Route(Address).RuleType);
        Learn("API.example.", Address);
        Learn("cdn.example", Address6);
        Assert.Equal("DOMAIN", Route(Address).RuleType);
        Assert.Same(Outbound.Reject, Route(Address).Outbound);
        Assert.Same(Outbound.Direct, Route(Address, "allowed.exe").Outbound);
        Assert.Equal("DOMAIN-SUFFIX", Route(Address6).RuleType);
        Learn("shared.example", Address);
        Assert.Equal("IP-CIDR", Route(Address).RuleType);
    }
}
