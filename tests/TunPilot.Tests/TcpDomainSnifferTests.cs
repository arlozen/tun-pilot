using System.Text;
using TunPilot.Network;
using Xunit;

namespace TunPilot.Tests;

internal static class TlsSamples
{
    internal static byte[] Vector(byte[] data) => [(byte)(data.Length >> 8), (byte)data.Length, .. data];

    internal static byte[] Record(byte[] part) => [22, 3, 1, .. Vector(part)];

    internal static byte[] ServerName(string name) =>
        [0, 0, .. Vector(Vector([0, .. Vector(Encoding.ASCII.GetBytes(name))]))];

    internal static byte[] Hello(params byte[][] extensions)
    {
        byte[] body = [3, 3, .. new byte[32], 1, 42, 0, 2, 0x13, 1, 1, 0,
            .. Vector(extensions.SelectMany(e => e).ToArray())];
        return [1, 0, .. Vector(body)];
    }
}

public sealed class TcpDomainSnifferTests
{
    [Fact]
    public void ClientHelloCanSpanRecordsIncludingSplitHandshakeAndExtensionHeaders()
    {
        byte[] hello = TlsSamples.Hello([0, 43, 0, 3, 2, 3, 4], TlsSamples.ServerName("Api.Example.COM"),
            [0, 21, .. TlsSamples.Vector(new byte[300])]);
        byte[] records = [.. TlsSamples.Record(hello[..1]), .. TlsSamples.Record(hello[1..3]),
            .. TlsSamples.Record(hello[3..60]), .. TlsSamples.Record(hello[60..])];
        CheckAllPrefixes(records, SniffResult.TlsSni, "api.example.com");
        CheckAllPrefixes(TlsSamples.Record(hello), SniffResult.TlsSni, "api.example.com");
    }

    [Fact]
    public void InvalidOrMissingSniIsNotUsedEvenWhenOtherBytesLookLikeNames()
    {
        byte[] sni = TlsSamples.ServerName("good.example");
        byte[] malformedList = [.. sni];
        malformedList[5]++;
        byte[] wrongType = [.. sni];
        wrongType[6] = 1;
        byte[] duplicate = [0, 0, .. TlsSamples.Vector(TlsSamples.Vector([.. sni[6..], .. sni[6..]]))];
        foreach (byte[] hello in new byte[][]
        {
            TlsSamples.Hello(), TlsSamples.Hello([0, 21, .. TlsSamples.Vector(sni)]),
            TlsSamples.Hello(sni, sni), TlsSamples.Hello(duplicate), TlsSamples.Hello(wrongType),
            TlsSamples.Hello(malformedList), TlsSamples.Hello(sni, [0, 21, 1, 0, 1]),
            TlsSamples.Hello(TlsSamples.ServerName("192.0.2.1")),
            TlsSamples.Hello(TlsSamples.ServerName("bad\0.example")),
            TlsSamples.Hello(TlsSamples.ServerName("bad..example")),
            TlsSamples.Hello(TlsSamples.ServerName("")),
            [2, .. TlsSamples.Hello(sni)[1..]], [1, 0, 0, 2, 3, 3]
        })
            CheckUnknown(TlsSamples.Record(hello));

        CheckUnknown([22, 3, 1, 0, 0]);
        CheckUnknown([22, 3, 1, 64, 1]);
        CheckUnknown([.. TlsSamples.Record([1, 0]), 23, 3, 3, 0, 1, 0]);
        CheckUnknown([.. TlsSamples.Record([1, 0xff, 0xff, 0xff])]);
    }

    [Theory]
    [InlineData("GET /a?q=b HTTP/1.1\r\nx-host: ignored\r\nhOsT:\tAPI.EXAMPLE.Com.:8080 \t\r\nX-After: ok", "api.example.com")]
    [InlineData("POST / HTTP/1.0\r\nHost:xn--bcher-kva.example", "xn--bcher-kva.example")]
    [InlineData("CONNECT web.example:443 HTTP/1.1\r\nHost: web.example:443", "web.example")]
    [InlineData("OPTIONS * HTTP/1.1\r\nHOST: site.example", "site.example")]
    public void HttpUsesOnlyOneCompleteRequestHeader(string header, string expected)
    {
        byte[] data = Encoding.ASCII.GetBytes(header + "\r\n\r\n");
        CheckAllPrefixes(data, SniffResult.HttpHost, expected);
        var sniffer = new TcpDomainSniffer();
        Assert.Equal(SniffResult.HttpHost, sniffer.Inspect([.. data, .. "Host: body.example\r\n\r\n"u8], out var name));
        Assert.Equal(expected, name);
    }

    [Theory]
    [InlineData("Host: one.example\r\nhost: two.example")]
    [InlineData("Host: one.example\r\n folded")]
    [InlineData("Host : one.example")]
    [InlineData("Host: a.example:0")]
    [InlineData("Host: a.example:65536")]
    [InlineData("Host: a.example:80x")]
    [InlineData("Host: a.example:")]
    [InlineData("Host: user@a.example")]
    [InlineData("Host: a.example/b")]
    [InlineData("Host: 127.0.0.1:80")]
    [InlineData("Host: [2001:db8::1]:80")]
    [InlineData("Host: \té.example")]
    [InlineData("Host: ")]
    [InlineData("Other: a.example\r\n\r\nHost: body.example")]
    public void InvalidOrMissingHostIsIgnored(string fields) =>
        CheckUnknown(Encoding.UTF8.GetBytes($"GET / HTTP/1.1\r\n{fields}\r\n\r\n"));

    [Theory]
    [InlineData("HTTP/1.1 200 OK")]
    [InlineData("PRI * HTTP/2.0")]
    [InlineData("GET  HTTP/1.1")]
    [InlineData("not a request")]
    [InlineData("SSH-2.0-client")]
    public void NonRequestsDoNotProvideAHost(string line) =>
        CheckUnknown(Encoding.ASCII.GetBytes($"{line}\r\nHost: ignored.example\r\n\r\n"));

    private static void CheckAllPrefixes(byte[] data, SniffResult expected, string name)
    {
        var sniffer = new TcpDomainSniffer();
        for (int i = 0; i < data.Length; i++)
        {
            Assert.Equal(SniffResult.NeedMore, sniffer.Inspect(data.AsSpan(0, i), out var incomplete));
            Assert.Null(incomplete);
        }
        Assert.Equal(expected, sniffer.Inspect(data, out var actual));
        Assert.Equal(name, actual);
    }

    private static void CheckUnknown(byte[] data)
    {
        Assert.Equal(SniffResult.Unknown, new TcpDomainSniffer().Inspect(data, out var name));
        Assert.Null(name);
    }
}
