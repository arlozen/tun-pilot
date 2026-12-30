using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TunPilot.Core;
using TunPilot.Proxy;
using Xunit;

namespace TunPilot.Tests;

public sealed class OutboundConnectorTests : IDisposable
{
    private readonly CancellationTokenSource _timeout = new(TimeSpan.FromSeconds(10));
    private CancellationToken Token => _timeout.Token;
    public void Dispose() => _timeout.Dispose();

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public async Task DirectConnectsToDestinationAndPreservesDatagramBoundaries(string loopback)
    {
        IPAddress local = IPAddress.Parse(loopback);
        using var listener = new TcpListener(local, 0);
        listener.Start();
        using var echo = new UdpClient(new IPEndPoint(local, 0));
        var bound = new List<EndPoint>();
        var connector = new OutboundConnector((socket, endpoint) =>
        {
            Assert.False(socket.Connected);
            bound.Add(endpoint);
        });
        using var client = await connector.ConnectTcpAsync(Outbound.Direct, (IPEndPoint)listener.LocalEndpoint, Token);
        using var peer = await listener.AcceptSocketAsync(Token);
        await peer.SendAsync("test"u8.ToArray(), SocketFlags.None, Token);
        using var stream = new NetworkStream(client);
        await ExpectAsync(stream, "74657374");

        var target = (IPEndPoint)echo.Client.LocalEndPoint!;
        await using var association = await connector.OpenUdpAsync(Outbound.Direct, target, Token);
        foreach (byte[] payload in new byte[][] { [], [1, 2, 3], [4] })
        {
            await association.SendAsync(payload, Token);
            var received = await echo.ReceiveAsync(Token);
            Assert.Equal(payload, received.Buffer);
            await echo.SendAsync(payload, received.RemoteEndPoint, Token);
            byte[] reply = new byte[8];
            int count = await association.ReceiveAsync(reply, Token);
            Assert.Equal(payload, reply[..count]);
        }
        Assert.Equal([listener.LocalEndpoint, target], bound);
    }

    [Theory]
    [InlineData("192.0.2.5", "01C000020501BB", "05000001000000000000")]
    [InlineData("2001:db8::9", "0420010DB800000000000000000000000901BB", "0500000303612E6201BB")]
    public async Task ConnectUsesSelectedProxyAndLeavesFirstStreamBytesIntact(string ip, string endpoint, string reply)
    {
        using var listener = Listen(out var proxy);
        var connector = new OutboundConnector(lookup: host =>
        {
            Assert.Equal(proxy.Host, host);
            return [IPAddress.Loopback];
        });
        var pending = connector.ConnectTcpAsync(proxy, new IPEndPoint(IPAddress.Parse(ip), 443), Token);
        using var control = await GreetAsync(listener);
        await ExpectAsync(control, "050100" + endpoint);
        await control.WriteAsync(Convert.FromHexString(reply[..6]), Token);
        await control.WriteAsync(Convert.FromHexString(reply[6..] + "6869"), Token);
        using var socket = await pending;
        using var stream = new NetworkStream(socket);
        await ExpectAsync(stream, "6869");
        await stream.WriteAsync(new byte[] { 42 }, Token);
        await ExpectAsync(control, "2A");
    }

    [Theory]
    [InlineData("05FF", "")]
    [InlineData("0502", "")]
    [InlineData("0400", "")]
    [InlineData("0500", "05050001")]
    [InlineData("0500", "05000101")]
    [InlineData("0500", "05000002")]
    [InlineData("0500", "0500000300")]
    [InlineData("0500", "05000004FF")]
    public async Task ProtocolFailuresNeverRetryDirect(string greeting, string response)
    {
        using var listener = Listen(out var proxy);
        int attempts = 0;
        var connector = new OutboundConnector((_, endpoint) =>
        {
            Assert.Equal(listener.LocalEndpoint, endpoint);
            attempts++;
        }, _ => [IPAddress.Loopback]);
        var pending = connector.ConnectTcpAsync(proxy, new IPEndPoint(IPAddress.Loopback, 443), Token);
        using (var control = await GreetAsync(listener, greeting))
        {
            if (response.Length != 0)
            {
                await ExpectAsync(control, "050100017F00000101BB");
                await control.WriteAsync(Convert.FromHexString(response), Token);
            }
        }
        var error = await Record.ExceptionAsync(async () => await pending);
        Assert.True(error is InvalidDataException or IOException);
        Assert.Equal(1, attempts);
    }

    [Theory]
    [InlineData("192.0.2.5", "00000001C00002050035")]
    [InlineData("2001:db8::9", "0000000420010DB80000000000000000000000090035")]
    public async Task UdpUsesRelayAndRejectsUnexpectedSourceFragmentsAndMalformedHeaders(string ip, string header)
    {
        using var listener = Listen(out var proxy);
        using var relay = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var relayAddress = (IPEndPoint)relay.Client.LocalEndPoint!;
        var bound = new List<EndPoint>();
        var connector = new OutboundConnector((_, endpoint) => bound.Add(endpoint), _ => [IPAddress.Loopback]);
        var pending = connector.OpenUdpAsync(proxy, new IPEndPoint(IPAddress.Parse(ip), 53), Token);
        using var control = await GreetAsync(listener);
        await ExpectAsync(control, "05030001000000000000");
        byte[] reply = Convert.FromHexString("05000001000000000000");
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(8), (ushort)relayAddress.Port);
        await control.WriteAsync(reply, Token);
        await using var association = await pending;
        Assert.Equal([listener.LocalEndpoint, relayAddress], bound);
        await association.SendAsync(new byte[] { 1, 2 }, Token);
        var packet = await relay.ReceiveAsync(Token);
        Assert.Equal(header + "0102", Convert.ToHexString(packet.Buffer));
        foreach (string invalid in new[] { "00", "01" + header[2..], "000001" + header[6..], header[..^2] + "36" })
            await relay.SendAsync(Convert.FromHexString(invalid), packet.RemoteEndPoint, Token);
        await relay.SendAsync(Convert.FromHexString(header + "FF"), packet.RemoteEndPoint, Token);
        byte[] buffer = new byte[8];
        Assert.Equal(1, await association.ReceiveAsync(buffer, Token));
        Assert.Equal(255, buffer[0]);
        var receiving = association.ReceiveAsync(buffer, Token);
        control.Close();
        var error = await Record.ExceptionAsync(async () => await receiving);
        Assert.True(error is SocketException or ObjectDisposedException);
        Assert.False(Token.IsCancellationRequested);
    }

    [Fact]
    public async Task DisposingActiveAssociationEndsControlStreamWithEof()
    {
        using var listener = Listen(out var proxy);
        using var relay = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var connector = new OutboundConnector(lookup: _ => [IPAddress.Loopback]);
        var pending = connector.OpenUdpAsync(proxy, new IPEndPoint(IPAddress.Loopback, 53), Token);
        using var control = await GreetAsync(listener);
        await ExpectAsync(control, "05030001000000000000");
        byte[] reply = Convert.FromHexString("050000017F0000010000");
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(8), (ushort)((IPEndPoint)relay.Client.LocalEndPoint!).Port);
        await control.WriteAsync(reply, Token);
        var association = await pending;
        await association.DisposeAsync();
        Assert.Equal(0, await control.ReadAsync(new byte[1], Token));
    }

    [Fact]
    public async Task RejectDoesNotOpenSocketsAndCancellationInterruptsHandshake()
    {
        using var listener = Listen(out var proxy);
        var connector = new OutboundConnector(lookup: _ => [IPAddress.Loopback]);
        var target = (IPEndPoint)listener.LocalEndpoint;
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await connector.ConnectTcpAsync(Outbound.Reject, target, Token));
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await connector.OpenUdpAsync(Outbound.Reject, target, Token));
        Assert.False(listener.Pending());
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Token);
        var pending = connector.OpenUdpAsync(proxy, target, cancel.Token);
        using var socket = await listener.AcceptSocketAsync(Token);
        using var stream = new NetworkStream(socket);
        await ExpectAsync(stream, "050100");
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await pending);
        Assert.Equal(0, await stream.ReadAsync(new byte[1], Token));
    }

    private static TcpListener Listen(out Outbound.Socks5 proxy)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        proxy = new Outbound.Socks5("proxy", "proxy.example", ((IPEndPoint)listener.LocalEndpoint).Port);
        return listener;
    }

    private async Task<NetworkStream> GreetAsync(TcpListener listener, string response = "0500")
    {
        var stream = new NetworkStream(await listener.AcceptSocketAsync(Token), ownsSocket: true);
        await ExpectAsync(stream, "050100");
        await stream.WriteAsync(Convert.FromHexString(response), Token);
        return stream;
    }

    private async Task ExpectAsync(Stream stream, string hex)
    {
        byte[] bytes = new byte[hex.Length / 2];
        await stream.ReadExactlyAsync(bytes, Token);
        Assert.Equal(hex, Convert.ToHexString(bytes));
    }
}
