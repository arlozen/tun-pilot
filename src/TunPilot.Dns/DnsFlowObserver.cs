using System.Buffers.Binary;
using System.Net.Sockets;
using TunPilot.Core;

namespace TunPilot.Dns;

// 状态只属于一个已经绑定目标的出口。即使端口、事务 ID 相同，也不跨连接配对应答。
internal sealed class DnsFlowObserver : IFlowObserver
{
    private readonly DnsAssociationCache _cache;
    private readonly TimeProvider _clock;
    private readonly Dictionary<ushort, (DnsQuestion Question, long SentAt)> _pending = [];
    private readonly FrameReader? _queries, _answers;

    internal DnsFlowObserver(DnsAssociationCache cache, ProtocolType protocol, TimeProvider clock)
    {
        _cache = cache;
        _clock = clock;
        if (protocol == ProtocolType.Tcp)
        {
            _queries = new FrameReader(Query);
            _answers = new FrameReader(Answer);
        }
    }

    public void Sent(ReadOnlySpan<byte> data)
    {
        if (_queries is null)
            Query(data);
        else
            _queries.Append(data);
    }

    public void Received(ReadOnlySpan<byte> data)
    {
        if (_answers is null)
            Answer(data);
        else
            _answers.Append(data);
    }

    private void Query(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
            return;
        _pending.Remove(BinaryPrimitives.ReadUInt16BigEndian(data));
        if (!DnsMessage.TryReadQuery(data, out var question))
            return;
        if (_pending.Count == 64)
            _pending.Remove(_pending.MinBy(item => item.Value.SentAt).Key);
        _pending[question.Id] = (question, _clock.GetTimestamp());
    }

    private void Answer(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2 || !_pending.TryGetValue(BinaryPrimitives.ReadUInt16BigEndian(data), out var pending))
            return;
        if (_clock.GetElapsedTime(pending.SentAt) >= TimeSpan.FromSeconds(10))
        {
            _pending.Remove(pending.Question.Id);
            return;
        }
        if (!DnsMessage.TryReadAnswer(data, pending.Question, out var answer))
            return;
        _pending.Remove(pending.Question.Id);
        _cache.Record(pending.Question.Name, answer);
    }

    // 长度字段也可能被拆分。每个方向最多保存一条未收齐的消息。
    private sealed class FrameReader(Action<ReadOnlySpan<byte>> process)
    {
        private int _headerBytes, _length, _used;
        private byte[] _buffer = [];

        internal void Append(ReadOnlySpan<byte> data)
        {
            while (!data.IsEmpty)
            {
                while (_headerBytes < 2 && !data.IsEmpty)
                {
                    _length = (_length << 8) | data[0];
                    _headerBytes++;
                    data = data[1..];
                }
                if (_headerBytes < 2)
                    return;
                if (_used == 0 && data.Length >= _length)
                {
                    process(data[.._length]);
                    data = data[_length..];
                }
                else
                {
                    if (_buffer.Length < _length)
                        _buffer = new byte[_length];
                    int count = Math.Min(_length - _used, data.Length);
                    data[..count].CopyTo(_buffer.AsSpan(_used));
                    _used += count;
                    data = data[count..];
                    if (_used < _length)
                        return;
                    process(_buffer.AsSpan(0, _length));
                }
                _headerBytes = _length = _used = 0;
            }
        }
    }
}
