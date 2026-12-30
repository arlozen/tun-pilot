using System.Net;

namespace TunPilot.Dns;

/// <summary>同一转发会话共享的 IP 到原查询域名映射。只有唯一、未过期的名称可用于分流。</summary>
public sealed class DnsAssociationCache
{
    private sealed class Entry(IPAddress address)
    {
        internal IPAddress Address { get; } = address;
        internal Dictionary<string, TimeSpan> Names { get; } = [];
        internal TimeSpan AmbiguousUntil;

        internal void Prune(TimeSpan now)
        {
            foreach (var item in Names)
                if (item.Value <= now)
                    Names.Remove(item.Key);
        }
    }

    private readonly TimeProvider _clock;
    private readonly long _start;
    private readonly int _capacity;
    private readonly Lock _gate = new();
    private readonly LinkedList<Entry> _order = [];
    private readonly Dictionary<IPAddress, LinkedListNode<Entry>> _entries = [];

    public DnsAssociationCache(int capacity = 4096, TimeProvider? clock = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(capacity);
        _capacity = capacity;
        _clock = clock ?? TimeProvider.System;
        _start = _clock.GetTimestamp();
    }

    public string? Lookup(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        lock (_gate)
        {
            if (!_entries.TryGetValue(address, out var node))
                return null;
            var entry = node.Value;
            var now = _clock.GetElapsedTime(_start);
            entry.Prune(now);
            if (entry.Names.Count == 0 && entry.AmbiguousUntil <= now)
            {
                _order.Remove(node);
                _entries.Remove(address);
            }
            return entry.Names.Count == 1 ? entry.Names.Keys.First() : null;
        }
    }

    internal void Record(string name, DnsAnswer answer)
    {
        if (answer.Ttl <= TimeSpan.Zero || answer.Addresses.Length == 0)
            return;
        lock (_gate)
        {
            var now = _clock.GetElapsedTime(_start);
            var expires = now + answer.Ttl;
            foreach (var address in answer.Addresses)
            {
                if (!_entries.TryGetValue(address, out var node))
                {
                    if (_entries.Count == _capacity)
                    {
                        _entries.Remove(_order.First!.Value.Address);
                        _order.RemoveFirst();
                    }
                    // 主动解析的返回值归调用方所有，不能把可变的 IPAddress 暴露为字典键。
                    var key = new IPAddress(address.GetAddressBytes());
                    _entries[key] = node = _order.AddLast(new Entry(key));
                }
                else
                {
                    _order.Remove(node);
                    _order.AddLast(node);
                }
                var entry = node.Value;
                entry.Prune(now);
                if (entry.AmbiguousUntil > now)
                {
                    if (expires > entry.AmbiguousUntil)
                        entry.AmbiguousUntil = expires;
                    continue;
                }
                entry.Names[name] = expires;
                // 限制同一个共享地址的名称数。溢出时不能淘汰到只剩一个任意的候选名称。
                if (entry.Names.Count > 8)
                {
                    entry.AmbiguousUntil = entry.Names.Values.Max();
                    entry.Names.Clear();
                }
            }
        }
    }
}
