using System.Net;
using System.Net.Sockets;
using TunPilot.Core;

namespace TunPilot.Proxy;

/// <summary>打开直连或无认证 SOCKS5 出口。所有实际连接在 Connect 前都经过同一个选路回调。</summary>
public sealed class OutboundConnector(
    Action<Socket, IPEndPoint>? bindSocket = null,
    Func<string, IReadOnlyList<IPAddress>>? lookup = null) : IOutboundConnector
{
    public async ValueTask<Socket> ConnectTcpAsync(Outbound outbound, IPEndPoint target,
        CancellationToken cancellationToken = default)
    {
        if (outbound == Outbound.Direct)
            return await ConnectAsync(target, ProtocolType.Tcp, cancellationToken);

        var control = await ConnectProxyAsync(RequireProxy(outbound, ProtocolType.Tcp, target), cancellationToken);
        try
        {
            await Socks5Protocol.RequestAsync(control, target, cancellationToken);
            return control;
        }
        catch
        {
            control.Dispose();
            throw;
        }
    }

    public async ValueTask<IUdpAssociation> OpenUdpAsync(Outbound outbound, IPEndPoint target,
        CancellationToken cancellationToken = default)
    {
        if (outbound == Outbound.Direct)
            return new UdpAssociation(await ConnectAsync(target, ProtocolType.Udp, cancellationToken));

        var control = await ConnectProxyAsync(RequireProxy(outbound, ProtocolType.Udp, target), cancellationToken);
        try
        {
            var (host, port) = await Socks5Protocol.RequestAsync(control, null, cancellationToken);
            if (port == 0)
                throw new InvalidDataException("SOCKS5 中继返回了零端口。");
            var peer = ((IPEndPoint)control.RemoteEndPoint!).Address;
            var address = Resolve(host).FirstOrDefault(ip => ip.Equals(IPAddress.Any)
                || ip.Equals(IPAddress.IPv6Any) || ip.AddressFamily == peer.AddressFamily)
                ?? throw new IOException("SOCKS5 中继与控制连接的地址族不匹配。");
            // 部分上游用通配地址表示控制连接的对端。
            if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any))
                address = peer;
            var relay = await ConnectAsync(new IPEndPoint(address, port), ProtocolType.Udp, cancellationToken);
            return new UdpAssociation(relay, control, Socks5Protocol.UdpHeader(target));
        }
        catch
        {
            control.Dispose();
            throw;
        }
    }

    private IReadOnlyList<IPAddress> Resolve(string host)
    {
        if (IPAddress.TryParse(host, out var address))
            return [address];
        return lookup?.Invoke(DomainName.Normalize(host))
            ?? throw new IOException("未提供代理主机名的解析结果。");
    }

    public async ValueTask ProbeAsync(Outbound.Socks5 proxy, CancellationToken token)
    {
        using var socket = await ConnectProxyAsync(proxy, token);
        await Socks5Protocol.GreetAsync(socket, token);
    }

    private static Outbound.Socks5 RequireProxy(Outbound outbound, ProtocolType protocol, IPEndPoint target)
    {
        if (outbound is not Outbound.Socks5 proxy)
            throw new InvalidOperationException("出口拒绝连接或不受支持。");

        if (proxy.Capabilities?.Allows(protocol, target.AddressFamily) == false)
            throw new NotSupportedException("代理未启用此协议和目标地址族。");
        return proxy;
    }

    private async ValueTask<Socket> ConnectProxyAsync(Outbound.Socks5 proxy, CancellationToken token)
    {
        var addresses = Resolve(proxy.Host);
        for (int i = 0; i < addresses.Count; i++)
        {
            try
            {
                return await ConnectAsync(new IPEndPoint(addresses[i], proxy.Port), ProtocolType.Tcp, token);
            }
            catch (SocketException) when (i + 1 < addresses.Count)
            {
                // 只尝试同一个代理的其他地址。协议错误或拒绝均不改走其他出口。
            }
        }
        throw new IOException("代理主机没有可用地址。");
    }

    private async ValueTask<Socket> ConnectAsync(IPEndPoint endpoint, ProtocolType protocol, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        bool tcp = protocol == ProtocolType.Tcp;
        var socket = new Socket(endpoint.AddressFamily, tcp ? SocketType.Stream : SocketType.Dgram, protocol);
        try
        {
            if (tcp)
                socket.NoDelay = true;
            bindSocket?.Invoke(socket, endpoint);
            await socket.ConnectAsync(endpoint, token);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
