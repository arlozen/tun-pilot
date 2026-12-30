using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using TunPilot.Core;

namespace TunPilot.Network;

// 仅终结本机协议栈到 TUN 的这一段 TCP。外部连接的可靠性和拥塞控制由出口套接字负责。
// 一个读取者串行处理包、上游数据和重传，确认前保留的字节不超过未缩放的接收窗口。
internal sealed class TcpFlow(ConnectionKey key, TransportPacket syn, Action<byte[]> send, IFlowObserver? observer)
{
    private const TcpFlags Ack = TcpFlags.Ack;
    private readonly Queue<(uint End, byte[] Bytes)> _pending = new();
    private readonly int _mss = Math.Min(syn.Mss, TransportPacket.MaxSegment);
    private uint _receiveNext = syn.Sequence + 1;
    private uint _next = BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4));
    private uint _unacknowledged;
    private ushort _window = syn.Window;
    private bool _established, _localFin, _remoteFin;
    private ReadOnlyMemory<byte> _prefix, _lastData;
    private bool _lastFin;
    private long _retryAt;
    private int _retries;

    private int Available => _window - (int)(_next - _unacknowledged);

    internal byte[] Reset() => _established
        ? TransportPacket.Tcp(key, TcpFlags.Rst | Ack, _next, _receiveNext)
        : syn.Reset(key);

    private void StartHandshake()
    {
        _unacknowledged = _next;
        Transmit(TcpFlags.Syn, []);
    }

    // 仅在出口依赖域名时提前应答 SYN。已确认的前缀由本连接保管，最后一段等出口写入后确认。
    internal async Task<(SniffResult Source, string? Domain)?> SniffAsync(ChannelReader<TransportPacket> input,
        CancellationTokenSource lifetime, ForwardingOptions options)
    {
        StartHandshake();
        var sniffer = new TcpDomainSniffer();
        byte[]? buffer = null;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        while (true)
        {
            TransportPacket segment;
            try
            {
                deadline.Token.ThrowIfCancellationRequested();
                segment = _established ? await input.ReadAsync(deadline.Token)
                    : await ReadHandshakeAsync(input, deadline.Token);
            }
            catch (OperationCanceledException) when (_established && !lifetime.IsCancellationRequested)
            {
                return (SniffResult.Unknown, null);
            }
            if (segment.IsReset)
            {
                if (segment.Sequence == _receiveNext)
                    return null;
                continue;
            }

            bool opening = !_established;
            if (!Accept(segment, out var data, out bool fin))
                continue;
            if (opening)
            {
                lifetime.CancelAfter(Timeout.Infinite);
                deadline.CancelAfter(options.SniffTimeout);
            }
            if (data.IsEmpty && !fin)
                continue;

            // 首段足够时直接检查原包。收到后续分段才分配重组缓冲区。
            var prefix = data[..Math.Min(data.Length, options.MaxSniffBytes - _prefix.Length)];
            if (!_prefix.IsEmpty)
            {
                if (buffer is null)
                {
                    buffer = new byte[options.MaxSniffBytes];
                    _prefix.CopyTo(buffer);
                }
                prefix.CopyTo(buffer.AsMemory(_prefix.Length));
                prefix = buffer.AsMemory(0, _prefix.Length + prefix.Length);
            }
            var source = sniffer.Inspect(prefix.Span, out string? domain);
            if (source != SniffResult.NeedMore || prefix.Length == options.MaxSniffBytes || fin)
            {
                // 保留完整末段，包括检查上限以外的字节。
                _lastData = data;
                _lastFin = fin;
                return (source, domain);
            }
            _prefix = prefix;
            _receiveNext += (uint)data.Length;
            SendAck();
        }
    }

    private async ValueTask<TransportPacket> ReadHandshakeAsync(ChannelReader<TransportPacket> input,
        CancellationToken token)
    {
        while (true)
        {
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
            attempt.CancelAfter(TimeSpan.FromMilliseconds(Math.Max(1, _retryAt - Environment.TickCount64)));
            try { return await input.ReadAsync(attempt.Token); }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { Retry(Environment.TickCount64); }
        }
    }

    internal async Task RunAsync(Socket socket, ChannelReader<TransportPacket> input,
        CancellationTokenSource lifetime, TimeSpan idle)
    {
        var token = lifetime.Token;
        using var stream = new NetworkStream(socket);
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(250));
        if (!_established)
            StartHandshake();
        else
        {
            if (!_prefix.IsEmpty)
            {
                await stream.WriteAsync(_prefix, token);
                observer?.Sent(_prefix.Span);
                _prefix = default;
            }
            await DeliverAsync(_lastData, _lastFin, socket, stream, token);
            _lastData = default;
        }

        var packet = input.ReadAsync(token).AsTask();
        var tick = timer.WaitForNextTickAsync(token).AsTask();
        Task<int>? read = null;
        byte[] buffer = new byte[16384];
        int offset = 0, length = 0;
        try
        {
            while (true)
            {
                token.ThrowIfCancellationRequested();
                if (_established && !_remoteFin && Available > 0 && read is null && length == 0)
                    read = stream.ReadAsync(buffer, token).AsTask();
                if (read is null)
                    await Task.WhenAny(packet, tick);
                else
                    await Task.WhenAny(packet, tick, read);

                if (packet.IsCompleted)
                {
                    var segment = await packet;
                    if (segment.IsReset && segment.Sequence == _receiveNext)
                        return;
                    if (!segment.IsReset && Accept(segment, out var data, out bool fin))
                        await DeliverAsync(data, fin, socket, stream, token);
                    lifetime.CancelAfter(idle);
                    if (_localFin && _remoteFin && _pending.Count == 0)
                        return;
                    packet = input.ReadAsync(token).AsTask();
                }
                if (read is { IsCompleted: true })
                {
                    length = await read;
                    offset = 0;
                    read = null;
                    lifetime.CancelAfter(idle);
                    if (length == 0)
                    {
                        _remoteFin = true;
                        Transmit(TcpFlags.Fin, []);
                    }
                }
                while (length > 0 && Available > 0)
                {
                    int count = Math.Min(Math.Min(_mss, length), Available);
                    observer?.Received(buffer.AsSpan(offset, count));
                    Transmit(TcpFlags.Psh, buffer.AsSpan(offset, count));
                    length -= count;
                    offset += count;
                }
                if (tick.IsCompleted)
                {
                    await tick;
                    Retry(Environment.TickCount64);
                    tick = timer.WaitForNextTickAsync(token).AsTask();
                }
            }
        }
        finally
        {
            lifetime.Cancel();
            await Task.WhenAll(packet, tick, read ?? Task.CompletedTask).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private bool Accept(TransportPacket segment, out ReadOnlyMemory<byte> data, out bool fin)
    {
        data = default;
        fin = false;
        if ((segment.Flags & TcpFlags.Syn) != 0)
        {
            if (!_established && segment.IsSyn && segment.Sequence == syn.Sequence)
                send(_pending.Peek().Bytes);
            else
                SendAck();
            return false;
        }
        if ((segment.Flags & Ack) == 0)
            return false;

        // 按模 2^32 比较。乱序包不缓存，重复 ACK 让本机重发缺失的区间。
        int overlap = (int)(_receiveNext - segment.Sequence);
        if (overlap < 0 || overlap > segment.Payload.Length ||
            segment.Ack - _unacknowledged > _next - _unacknowledged)
        {
            SendAck();
            return false;
        }
        if (!_established && segment.Ack != _next)
            return false;
        _established = true;
        _window = segment.Window;
        if (segment.Ack != _unacknowledged)
        {
            _unacknowledged = segment.Ack;
            while (_pending.TryPeek(out var item) && (int)(item.End - segment.Ack) <= 0)
                _pending.Dequeue();
            ScheduleRetry();
        }
        fin = (segment.Flags & TcpFlags.Fin) != 0;
        data = segment.Payload[overlap..];
        if (!segment.Payload.IsEmpty && data.IsEmpty && !fin)
            SendAck();
        return true;
    }

    private async ValueTask DeliverAsync(ReadOnlyMemory<byte> data, bool fin, Socket socket, NetworkStream stream,
        CancellationToken token)
    {
        if (data.IsEmpty && !fin)
            return;
        if (!_localFin)
        {
            if (!data.IsEmpty)
            {
                // 只有成功写入出口才推进 ACK。队列满时由本机 TCP 重传，不能重复交付。
                await stream.WriteAsync(data, token);
                observer?.Sent(data.Span);
                _receiveNext += (uint)data.Length;
            }
            if (fin)
            {
                socket.Shutdown(SocketShutdown.Send);
                _localFin = true;
                _receiveNext++;
            }
        }
        SendAck();
    }

    private void SendAck() => send(TransportPacket.Tcp(key, Ack, _next, _receiveNext));

    private void Transmit(TcpFlags flags, ReadOnlySpan<byte> payload)
    {
        byte[] bytes = TransportPacket.Tcp(key, flags | Ack, _next, _receiveNext, payload);
        _next += (uint)payload.Length + (flags is TcpFlags.Syn or TcpFlags.Fin ? 1u : 0u);
        if (_pending.Count == 0)
            ScheduleRetry();
        _pending.Enqueue((_next, bytes));
        send(bytes);
    }

    private void ScheduleRetry()
    {
        _retries = 0;
        _retryAt = Environment.TickCount64 + 1000;
    }

    private void Retry(long now)
    {
        if (now < _retryAt)
            return;
        if (_pending.TryPeek(out var first))
        {
            if (_retries >= 6)
                throw new TimeoutException("本机 TCP 长时间未确认已发送的报文。");
            send(first.Bytes);
            _retryAt = now + (1000 << Math.Min(++_retries, 3));
        }
        else if (_window == 0)
        {
            send(TransportPacket.Tcp(key, Ack, _next - 1, _receiveNext));
            _retryAt = now + 1000;
        }
    }
}
