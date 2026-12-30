using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using TunPilot.Core;

namespace TunPilot.Network;

internal enum SniffResult { NeedMore, Unknown, TlsSni, HttpHost }

// 每条连接只检查开头的一次 ClientHello 或 HTTP 请求。调用方提供逐步增长、有上限的连续前缀。
internal sealed class TcpDomainSniffer
{
    private int _offset;
    private ArrayBufferWriter<byte>? _handshake;
    private bool _requestLineChecked;

    internal SniffResult Inspect(ReadOnlySpan<byte> prefix, out string? domain)
    {
        domain = null;
        if (prefix.IsEmpty)
            return SniffResult.NeedMore;
        return prefix[0] == 22 ? ReadTls(prefix, out domain) : ReadHttp(prefix, out domain);
    }

    private SniffResult ReadTls(ReadOnlySpan<byte> prefix, out string? domain)
    {
        domain = null;
        // TCP 分段和 TLS 记录边界彼此独立，握手头本身也可以跨记录。
        while (prefix.Length - _offset >= 5)
        {
            var record = prefix[_offset..];
            int size = Read16(record[3..]);
            if (record[0] != 22 || record[1] != 3 || record[2] > 3 || size is 0 or > 16384)
                return SniffResult.Unknown;
            if (record.Length < 5 + size)
                break;
            _offset += 5 + size;
            var message = record.Slice(5, size);
            if (_handshake is not null)
            {
                _handshake.Write(message);
                message = _handshake.WrittenSpan;
            }
            if (message[0] != 1)
                return SniffResult.Unknown;
            if (message.Length >= 4)
            {
                int length = (message[1] << 16) | Read16(message[2..]);
                if (length < 41 || length > ushort.MaxValue)
                    return SniffResult.Unknown;
                if (message.Length >= length + 4)
                {
                    domain = ClientHelloName(message.Slice(4, length));
                    return domain is null ? SniffResult.Unknown : SniffResult.TlsSni;
                }
            }
            if (_handshake is null)
            {
                _handshake = new ArrayBufferWriter<byte>();
                _handshake.Write(message);
            }
        }
        return SniffResult.NeedMore;
    }

    private static string? ClientHelloName(ReadOnlySpan<byte> hello)
    {
        if (hello[0] != 3 || hello[1] > 3)
            return null;
        var rest = hello[34..]; // legacy_version 和 random
        if (!TakeVector(ref rest, 1, out var session) || session.Length > 32 ||
            !TakeVector(ref rest, 2, out var ciphers) || ciphers.IsEmpty || ciphers.Length % 2 != 0 ||
            !TakeVector(ref rest, 1, out var compression) || compression.IsEmpty ||
            !TakeVector(ref rest, 2, out var extensions) || !rest.IsEmpty)
            return null;

        string? name = null;
        while (!extensions.IsEmpty)
        {
            if (extensions.Length < 4)
                return null;
            int type = Read16(extensions);
            extensions = extensions[2..];
            if (!TakeVector(ref extensions, 2, out var value))
                return null;
            if (type != 0)
                continue;

            // server_name 只接受唯一的 host_name。检查完其余扩展再返回。
            if (name is not null || value.Length < 5 || Read16(value) != value.Length - 2 ||
                value[2] != 0 || Read16(value[3..]) != value.Length - 5)
                return null;
            name = Normalize(value[5..]);
            if (name is null)
                return null;
        }
        return name;
    }

    private static int Read16(ReadOnlySpan<byte> bytes) => BinaryPrimitives.ReadUInt16BigEndian(bytes);

    private static bool TakeVector(ref ReadOnlySpan<byte> input, int width, out ReadOnlySpan<byte> value)
    {
        value = default;
        if (input.Length < width)
            return false;
        int size = width == 1 ? input[0] : Read16(input);
        if (input.Length - width < size)
            return false;
        value = input.Slice(width, size);
        input = input[(width + size)..];
        return true;
    }

    private SniffResult ReadHttp(ReadOnlySpan<byte> prefix, out string? domain)
    {
        domain = null;
        if (!_requestLineChecked)
        {
            if (!TokenChars.Contains(prefix[0]))
                return SniffResult.Unknown;
            int end = prefix[_offset..].IndexOf((byte)'\n');
            if (end < 0)
            {
                _offset = prefix.Length;
                return SniffResult.NeedMore;
            }
            end += _offset;
            if (end == 0 || prefix[end - 1] != '\r' || !RequestLine(prefix[..(end - 1)]))
                return SniffResult.Unknown;
            _requestLineChecked = true;
            _offset = end - 1;
        }

        // 等到头部结束才能排除重复 Host。不得在正文或后续请求中搜索。
        int boundary = prefix[_offset..].IndexOf("\r\n\r\n"u8);
        if (boundary < 0)
        {
            _offset = prefix.Length - 3;
            return SniffResult.NeedMore;
        }
        var headers = prefix[..(_offset + boundary)];
        int start = headers.IndexOf("\r\n"u8);
        if (start < 0)
            return SniffResult.Unknown;
        domain = HttpHost(headers[(start + 2)..]);
        return domain is null ? SniffResult.Unknown : SniffResult.HttpHost;
    }

    private static readonly SearchValues<byte> TokenChars = SearchValues.Create(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~"u8);

    private static bool RequestLine(ReadOnlySpan<byte> line)
    {
        int space = line.IndexOf((byte)' ');
        if (space <= 0 || line[..space].ContainsAnyExcept(TokenChars) ||
            !(line.EndsWith(" HTTP/1.1"u8) || line.EndsWith(" HTTP/1.0"u8)))
            return false;
        return space + 1 < line.Length - 9 &&
            !line[(space + 1)..^9].ContainsAnyExceptInRange((byte)0x21, (byte)0x7e);
    }

    private static string? HttpHost(ReadOnlySpan<byte> headers)
    {
        string? name = null;
        foreach (var range in headers.Split("\r\n"u8))
        {
            var field = headers[range];
            int colon = field.IndexOf((byte)':');
            if (colon <= 0 || field[..colon].ContainsAnyExcept(TokenChars) ||
                field.ContainsAny((byte)'\r', (byte)'\n', (byte)0))
                return null;
            if (!Ascii.EqualsIgnoreCase(field[..colon], "Host"u8))
                continue;
            if (name is not null)
                return null;
            var host = field[(colon + 1)..].Trim(" \t"u8);
            int port = host.IndexOf((byte)':');
            if (port >= 0)
            {
                var digits = host[(port + 1)..];
                if (digits.IsEmpty || digits.ContainsAnyExceptInRange((byte)'0', (byte)'9') ||
                    !ushort.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var number) || number == 0)
                    return null;
                host = host[..port];
            }
            name = Normalize(host);
            if (name is null)
                return null;
        }
        return name;
    }

    private static string? Normalize(ReadOnlySpan<byte> host)
    {
        if (host.Length is 0 or > 254 || host.ContainsAnyExceptInRange((byte)0x21, (byte)0x7e))
            return null;
        try { return DomainName.Normalize(Encoding.ASCII.GetString(host)); }
        catch (ArgumentException) { return null; }
    }
}
