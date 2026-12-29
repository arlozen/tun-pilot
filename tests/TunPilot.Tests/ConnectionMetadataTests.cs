using System.Net;
using System.Net.Sockets;
using TunPilot.Core;
using Xunit;

namespace TunPilot.Tests;

public sealed class ConnectionMetadataTests
{
    [Fact]
    public void DomainOnlyDoesNotInventAnAddressOrAddressFamily()
    {
        var request = new ConnectionMetadata(ProtocolType.Tcp, 443, domain: "API.Example.Com.");

        Assert.Equal("api.example.com", request.Domain);
        Assert.Null(request.DestinationAddress);
        Assert.Null(request.AddressFamily);
        Assert.Null(request.ProcessName);
        Assert.Null(request.ProcessPath);
        Assert.Null(request.Process);
    }

    [Fact]
    public void SnapshotProvidesOneConsistentProcessForAllRules()
    {
        var identity = new ProcessIdentity(10, DateTimeOffset.UnixEpoch);
        var process = new ProcessSnapshot(identity, processPath: "C:/Tools/App.exe");
        var request = new ConnectionMetadata(ProtocolType.Tcp, 443, domain: "example.com", process: process);

        Assert.Same(process, request.Process);
        Assert.Equal("App.exe", request.ProcessName);
        Assert.Equal(@"C:\Tools\App.exe", request.ProcessPath);
        Assert.Throws<ArgumentException>(() => new ConnectionMetadata(ProtocolType.Tcp, 443,
            domain: "example.com", processName: "other.exe", process: process));
        Assert.Throws<ArgumentException>(() => new ProcessSnapshot(identity, "other.exe", "C:/Tools/App.exe"));
        Assert.Throws<ArgumentException>(() => new ConnectionMetadata(ProtocolType.Tcp, 443,
            domain: "example.com", processName: "other.exe", processPath: "C:/Tools/App.exe"));
    }

    [Theory]
    [InlineData("192.0.2.53", AddressFamily.InterNetwork)]
    [InlineData("2001:db8::53", AddressFamily.InterNetworkV6)]
    public void AddressFamilyComesFromTheSuppliedIp(string literal, AddressFamily family)
    {
        var address = IPAddress.Parse(literal);
        var request = new ConnectionMetadata(ProtocolType.Udp, 53, address, "dns.example");

        Assert.Equal(address, request.DestinationAddress);
        Assert.Equal(family, request.AddressFamily);
        Assert.Equal("dns.example", request.Domain);
    }

    [Theory]
    [InlineData(ProtocolType.Tcp, 0, "destinationPort")]
    [InlineData(ProtocolType.Udp, 65536, "destinationPort")]
    [InlineData(ProtocolType.Icmp, 53, "protocol")]
    public void RejectsUnsupportedTransportOrPort(ProtocolType protocol, int port, string parameter)
    {
        Assert.Throws<ArgumentOutOfRangeException>(parameter, () =>
            new ConnectionMetadata(protocol, port, domain: "example.org"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("example..org")]
    [InlineData("example.org:443")]
    [InlineData("192.0.2.1")]
    public void RequiresAValidDomainWhenIpIsAbsent(string? domain)
    {
        Assert.Throws<ArgumentException>(() => new ConnectionMetadata(ProtocolType.Tcp, 443, domain: domain));
    }
}
