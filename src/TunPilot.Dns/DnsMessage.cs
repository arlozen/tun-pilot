using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using TunPilot.Core;

namespace TunPilot.Dns;

internal readonly record struct DnsQuestion(ushort Id, string Name, ushort Type);
internal sealed record DnsAnswer(IPAddress[] Addresses, TimeSpan Ttl, int ResponseCode = 0, bool Truncated = false);

// 只解释标准单问题 IN A/AAAA。逐节检查边界，整包有效后才允许发布地址。
internal static class DnsMessage
{
    private const ushort A = 1, Cname = 5, Aaaa = 28, Opt = 41;

    internal static byte[] CreateQuery(string domain, AddressFamily family, out DnsQuestion question)
    {
        ushort type = family switch
        {
            AddressFamily.InterNetwork => A,
            AddressFamily.InterNetworkV6 => Aaaa,
            _ => throw new ArgumentOutOfRangeException(nameof(family))
        };
        string name = DomainName.Normalize(domain);
        ushort id = (ushort)RandomNumberGenerator.GetInt32(65536);
        question = new(id, name, type);
        byte[] bytes = new byte[12 + name.Length + 2 + 4];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, id);
        bytes[2] = 1; // RD
        bytes[5] = 1;
        int offset = 12;
        foreach (string label in name.Split('.'))
        {
            bytes[offset++] = (byte)label.Length;
            offset += Encoding.ASCII.GetBytes(label, bytes.AsSpan(offset));
        }
        bytes[^3] = (byte)type;
        bytes[^1] = 1;
        return bytes;
    }

    internal static bool TryReadQuery(ReadOnlySpan<byte> bytes, out DnsQuestion question)
    {
        var reader = new Reader(bytes);
        return reader.ReadQuestion(false, out question, out _) && reader.Answers == 0 && reader.Authorities == 0
            && reader.ReadRemaining();
    }

    internal static bool TryReadAnswer(ReadOnlySpan<byte> bytes, DnsQuestion expected,
        [NotNullWhen(true)] out DnsAnswer? answer)
    {
        answer = null;
        var reader = new Reader(bytes);
        if (!reader.ReadQuestion(true, out var question, out int flags) || question != expected)
            return false;
        if ((flags & 0x0200) != 0)
        {
            answer = new([], TimeSpan.Zero, Truncated: true);
            return true;
        }

        var aliases = new Dictionary<string, (string Target, uint Ttl)>();
        var records = new Dictionary<string, List<(IPAddress Address, uint Ttl)>>();
        for (int i = 0; i < reader.Answers; i++)
        {
            if (!reader.ReadRecord(out var owner, out int type, out int group, out uint ttl, out int end))
                return false;
            if (group == 1 && type == Cname)
            {
                if (!reader.ReadName(out string target) || reader.Position != end || target.Length == 0)
                    return false;
                if (aliases.TryGetValue(owner, out var previous))
                {
                    if (previous.Target != target)
                        return false;
                    ttl = Math.Min(ttl, previous.Ttl);
                }
                aliases[owner] = (target, ttl);
            }
            else if (group == 1 && type is A or Aaaa)
            {
                if (end - reader.Position != (type == A ? 4 : 16))
                    return false;
                if (type == question.Type)
                {
                    if (!records.TryGetValue(owner, out var list))
                        records[owner] = list = [];
                    list.Add((new IPAddress(bytes[reader.Position..end]), ttl));
                }
            }
            reader.Position = end;
        }
        if (!reader.ReadRemaining())
            return false;

        int code = flags & 15;
        string name = question.Name;
        uint lifetime = uint.MaxValue;
        // 不依赖 Answer 顺序，不接受无关地址、循环别名或同时拥有别名和地址的节点。
        for (int hops = 0; aliases.TryGetValue(name, out var alias); hops++)
        {
            if (hops >= aliases.Count || records.ContainsKey(name))
                return false;
            lifetime = Math.Min(lifetime, alias.Ttl);
            name = alias.Target;
        }
        if (code != 0 || !records.TryGetValue(name, out var addresses))
            answer = new([], TimeSpan.Zero, code);
        else
        {
            lifetime = Math.Min(lifetime, addresses.Min(item => item.Ttl));
            answer = new(addresses.Select(item => item.Address).Distinct().ToArray(), TimeSpan.FromSeconds(lifetime));
        }
        return true;
    }

    private ref struct Reader(ReadOnlySpan<byte> message)
    {
        private readonly ReadOnlySpan<byte> bytes = message;
        private readonly HashSet<int> _labels = [];
        internal int Position;
        internal int Answers, Authorities;
        private int _additional;

        internal bool ReadQuestion(bool reply, out DnsQuestion question, out int flags)
        {
            question = default;
            flags = 0;
            if (bytes.Length is < 12 or > ushort.MaxValue)
                return false;
            int id = Read16();
            flags = Read16();
            // QR、Opcode、保留位。查询还必须没有 TC 和 RCODE。允许 AD/CD。
            if ((flags & 0xf840) != (reply ? 0x8000 : 0) || !reply && (flags & 0x020f) != 0 || Read16() != 1)
                return false;
            Answers = Read16();
            Authorities = Read16();
            _additional = Read16();
            if (Answers + Authorities + _additional > 512 || !ReadName(out string name) || Position + 4 > bytes.Length)
                return false;
            int type = Read16();
            if (type is not (A or Aaaa) || Read16() != 1)
                return false;
            try { question = new((ushort)id, DomainName.Normalize(name), (ushort)type); }
            catch (ArgumentException) { return false; }
            return true;
        }

        internal bool ReadRecord(out string owner, out int type, out int group, out uint ttl, out int end)
        {
            type = group = end = 0;
            ttl = 0;
            if (!ReadName(out owner) || Position + 10 > bytes.Length)
                return false;
            type = Read16();
            group = Read16();
            ttl = BinaryPrimitives.ReadUInt32BigEndian(bytes[Position..]);
            Position += 4;
            if (type != Opt && ttl > int.MaxValue)
                ttl = 0;
            int length = Read16();
            end = Position + length;
            return end <= bytes.Length;
        }

        internal bool ReadRemaining()
        {
            bool opt = false;
            for (int i = 0; i < Authorities + _additional; i++)
            {
                if (!ReadRecord(out string owner, out int type, out _, out uint ttl, out int end))
                    return false;
                if (type == Opt)
                {
                    // OPT 的 TTL 高两字节分别为扩展返回码和 EDNS 版本。
                    if (i < Authorities || opt || owner.Length != 0 || (ttl >> 16) != 0)
                        return false;
                    opt = true;
                }
                Position = end;
            }
            return Position == bytes.Length;
        }

        private int Read16()
        {
            int value = BinaryPrimitives.ReadUInt16BigEndian(bytes[Position..]);
            Position += 2;
            return value;
        }

        internal bool ReadName(out string name)
        {
            name = "";
            Span<byte> text = stackalloc byte[253];
            int size = 0, start = Position, cursor = start, resume = -1, jumps = 0;
            while (cursor < bytes.Length)
            {
                int label = cursor;
                int count = bytes[cursor++];
                if (count == 0)
                {
                    _labels.Add(label);
                    Position = resume < 0 ? cursor : resume;
                    name = Encoding.ASCII.GetString(text[..size]).ToLowerInvariant();
                    return true;
                }
                if ((count & 0xc0) == 0xc0)
                {
                    if (cursor == bytes.Length || ++jumps > 32)
                        return false;
                    int target = ((count & 63) << 8) | bytes[cursor++];
                    // 只能回指已完整读取的名称中的标签边界，不能指向头、数据或自身。
                    if (target >= start || !_labels.Contains(target))
                        return false;
                    _labels.Add(label);
                    if (resume < 0)
                        resume = cursor;
                    start = cursor = target;
                    continue;
                }
                if (count > 63 || cursor + count > bytes.Length || size + count + (size == 0 ? 0 : 1) > text.Length)
                    return false;
                _labels.Add(label);
                if (size > 0)
                    text[size++] = (byte)'.';
                foreach (byte value in bytes.Slice(cursor, count))
                {
                    if (value is < 0x21 or > 0x7e or (byte)'.')
                        return false;
                    text[size++] = value;
                }
                cursor += count;
            }
            return false;
        }
    }
}
