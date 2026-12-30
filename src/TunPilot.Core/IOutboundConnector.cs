using System.Net;
using System.Net.Sockets;

namespace TunPilot.Core;

/// <summary>为一条已经分流的连接打开出口。调用方拥有返回的套接字或关联。</summary>
public interface IOutboundConnector
{
    ValueTask<Socket> ConnectTcpAsync(Outbound outbound, IPEndPoint target, CancellationToken cancellationToken);
    ValueTask<IUdpAssociation> OpenUdpAsync(Outbound outbound, IPEndPoint target, CancellationToken cancellationToken);
}

/// <summary>仅与指定目标交换完整数据报。允许同时进行一次发送和一次接收，零长度也是数据报。</summary>
public interface IUdpAssociation : IAsyncDisposable
{
    ValueTask SendAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken);
    ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken);
}
