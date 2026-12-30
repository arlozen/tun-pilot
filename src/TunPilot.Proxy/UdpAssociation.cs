using System.Buffers;
using System.Net.Sockets;
using TunPilot.Core;

namespace TunPilot.Proxy;

internal sealed class UdpAssociation(Socket datagrams, Socket? control = null, byte[]? header = null) : IUdpAssociation
{
    private readonly Task _watch = control is null ? Task.CompletedTask : WatchControlAsync(control, datagrams);

    private static async Task WatchControlAsync(Socket control, Socket datagrams)
    {
        // UDP ASSOCIATE 后控制连接应一直静默。收到数据、EOF 或连接错误都终止关联并唤醒接收者。
        try { await control.ReceiveAsync(new byte[1], SocketFlags.None); }
        catch (Exception error) when (error is SocketException or ObjectDisposedException) { }
        finally { datagrams.Dispose(); }
    }

    public async ValueTask SendAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken)
    {
        if (header is null)
        {
            await datagrams.SendAsync(payload, SocketFlags.None, cancellationToken);
            return;
        }

        int size = header.Length + payload.Length;
        byte[] packet = ArrayPool<byte>.Shared.Rent(size);
        try
        {
            header.CopyTo(packet, 0);
            payload.CopyTo(packet.AsMemory(header.Length));
            await datagrams.SendAsync(packet.AsMemory(0, size), SocketFlags.None, cancellationToken);
        }
        finally { ArrayPool<byte>.Shared.Return(packet); }
    }

    public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        byte[]? rented = buffer.Length < ushort.MaxValue ? ArrayPool<byte>.Shared.Rent(ushort.MaxValue) : null;
        Memory<byte> packet = rented is null ? buffer : rented;
        try
        {
            while (true)
            {
                int length = await datagrams.ReceiveAsync(packet, SocketFlags.None, cancellationToken);
                // 已连接的 UDP 套接字限制中继来源。再核对 RSV、FRAG、原目标地址与端口。
                if (header is not null && !packet.Span[..length].StartsWith(header))
                    continue;
                int offset = header?.Length ?? 0;
                int count = length - offset;
                if (count > buffer.Length)
                    throw new SocketException((int)SocketError.MessageSize);
                packet.Slice(offset, count).CopyTo(buffer);
                return count;
            }
        }
        finally
        {
            if (rented is not null)
                ArrayPool<byte>.Shared.Return(rented);
        }
    }

    public async ValueTask DisposeAsync()
    {
        datagrams.Dispose();
        // Windows 在挂起 ReceiveAsync 时直接释放套接字可能发 RST，先显式结束控制流。
        try { control?.Shutdown(SocketShutdown.Both); }
        catch (Exception error) when (error is SocketException or ObjectDisposedException) { }
        finally { control?.Dispose(); }
        await _watch;
    }
}
