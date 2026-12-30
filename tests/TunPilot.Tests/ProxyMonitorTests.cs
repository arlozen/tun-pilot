using System.Net;
using System.Net.Sockets;
using TunPilot.Core;
using TunPilot.Proxy;
using TunPilot.Service;
using Xunit;

namespace TunPilot.Tests;

public sealed class ProxyMonitorTests
{
    [Fact]
    public async Task HandshakeProbeClosesWithoutTargetAndCannotMarkTcpAsVerified()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        var proxy = new Outbound.Socks5("local", "127.0.0.1", endpoint.Port);
        var monitor = new ProxyMonitor(new OutboundConnector());
        Assert.Equal("Unknown", monitor.Read(proxy).State);
        var probe = monitor.ProbeAsync(proxy, null, stop.Token);
        using var peer = await listener.AcceptTcpClientAsync(stop.Token);
        var stream = peer.GetStream();
        byte[] greeting = new byte[3];
        await stream.ReadExactlyAsync(greeting, stop.Token);
        Assert.Equal(new byte[] { 5, 1, 0 }, greeting);
        Assert.Equal("Checking", monitor.Read(proxy).State);
        await stream.WriteAsync(new byte[] { 5, 0 }, stop.Token);
        Assert.True(await probe);
        Assert.Equal(0, await stream.ReadAsync(greeting, stop.Token));
        var sample = monitor.Read(proxy);
        Assert.Equal("Available", sample.State);
        Assert.False(sample.Tcp4);
        Assert.Equal("Handshake", sample.Operation);
        Assert.Equal("Unknown", monitor.Read(proxy with { }).State);
    }

    [Theory]
    [InlineData(7, "CommandUnsupported")]
    [InlineData(8, "AddressUnsupported")]
    public async Task ProtocolRefusalAndOutageNeverDialDirectAndNextAttemptRecovers(byte reason, string expected)
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        var proxy = new Outbound.Socks5("proxy", "127.0.0.1", endpoint.Port);
        var target = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 443);
        int attempts = 0;
        var monitor = new ProxyMonitor(new OutboundConnector((_, peer) =>
        {
            Assert.Equal(endpoint, peer);
            if (++attempts == 2)
                throw new SocketException((int)SocketError.ConnectionRefused);
        }));

        async Task AnswerAsync(byte code)
        {
            using var peer = await listener.AcceptTcpClientAsync(stop.Token);
            var stream = peer.GetStream();
            await stream.ReadExactlyAsync(new byte[3], stop.Token);
            await stream.WriteAsync(new byte[] { 5, 0 }, stop.Token);
            await stream.ReadExactlyAsync(new byte[10], stop.Token);
            await stream.WriteAsync(new byte[] { 5, code, 0, 1, 0, 0, 0, 0, 0, 0 }, stop.Token);
        }

        var failed = monitor.ConnectTcpAsync(proxy, target, stop.Token);
        await AnswerAsync(reason);
        await Assert.ThrowsAsync<Socks5Exception>(async () => await failed);
        Assert.Equal(expected, monitor.Read(proxy).Error);
        Assert.Equal("Degraded", monitor.Read(proxy).State);
        await Assert.ThrowsAsync<SocketException>(async () => await monitor.ConnectTcpAsync(proxy, target, stop.Token));
        Assert.Equal("Unavailable", monitor.Read(proxy).State);
        Assert.Equal(2, monitor.Read(proxy).ConsecutiveFailures);
        var restored = monitor.ConnectTcpAsync(proxy, target, stop.Token);
        await AnswerAsync(0);
        using var socket = await restored;
        Assert.Equal(3, attempts);
        Assert.Equal("Available", monitor.Read(proxy).State);
        Assert.Equal(0, monitor.Read(proxy).ConsecutiveFailures);
        Assert.Equal(2, monitor.Read(proxy).Failures);
        Assert.True(monitor.Read(proxy).Tcp4);
        Assert.False(monitor.Read(proxy).Udp4);
    }
}
