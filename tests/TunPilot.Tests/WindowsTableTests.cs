using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TunPilot.Network;
using Xunit;

namespace TunPilot.Tests;

public sealed class WindowsTableTests
{
    private const int Port = 0xABCD;
    private const int Pid = 123456;
    private static readonly DateTimeOffset Bound = DateTimeOffset.UnixEpoch.AddTicks(1234567);

    [Theory]
    [InlineData(ProtocolType.Tcp, AddressFamily.InterNetwork, 160, 4, 8, 20, 24)]
    [InlineData(ProtocolType.Tcp, AddressFamily.InterNetworkV6, 192, 0, 20, 52, 56)]
    [InlineData(ProtocolType.Udp, AddressFamily.InterNetwork, 160, 0, 4, 8, 16)]
    [InlineData(ProtocolType.Udp, AddressFamily.InterNetworkV6, 176, 0, 20, 24, 32)]
    public void DecodesSecondRowWithNativePaddingPortsScopesAndFileTime(ProtocolType protocol,
        AddressFamily family, int size, int address, int port, int pid, int time)
    {
        var table = new byte[8 + size * 2];
        table[0] = 2;
        bool v6 = family == AddressFamily.InterNetworkV6;
        var row = table.AsSpan(8 + size);
        var local = IPAddress.Parse(v6 ? "fe80::a%17" : "192.0.2.10");
        local.GetAddressBytes().CopyTo(row[address..]);
        if (v6)
            row[19] = 17;
        row[port] = 0xAB;
        row[port + 1] = 0xCD;
        BinaryPrimitives.WriteInt32LittleEndian(row[pid..], Pid);
        BinaryPrimitives.WriteInt64LittleEndian(row[time..], Bound.ToFileTime());
        IPAddress? remote = null;
        if (protocol == ProtocolType.Tcp)
        {
            row[v6 ? 48 : 0] = 5;
            remote = IPAddress.Parse(v6 ? "fe80::b%18" : "203.0.113.1");
            remote.GetAddressBytes().CopyTo(row[(v6 ? 24 : 12)..]);
            if (v6)
                row[43] = 18;
            BinaryPrimitives.WriteUInt16BigEndian(row[(v6 ? 44 : 16)..], 443);
        }

        var result = WindowsConnectionTableProvider.Decode(table, protocol, family, Port);
        Assert.Equal(new ConnectionRow(local, Port, Pid, Bound, remote, remote is null ? 0 : 443),
            Assert.Single(result));
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(2, false)]
    [InlineData(3, true)]
    [InlineData(4, true)]
    [InlineData(5, true)]
    [InlineData(11, false)]
    [InlineData(12, false)]
    public void IgnoresListenerAndClosingTcpRows(byte state, bool expected)
    {
        var table = new byte[168];
        table[0] = 1;
        table[8] = state;
        BinaryPrimitives.WriteUInt16BigEndian(table.AsSpan(16), Port);
        var rows = WindowsConnectionTableProvider.Decode(table, ProtocolType.Tcp, AddressFamily.InterNetwork, Port);
        Assert.Equal(expected, rows.Count == 1);
        if (expected)
            Assert.Null(rows[0].BoundAt);
    }

    [Fact]
    public void RejectsTruncatedTablesInsteadOfUsingAnIncompleteSetOfCandidates()
    {
        static IReadOnlyList<ConnectionRow> Parse(byte[] data) =>
            WindowsConnectionTableProvider.Decode(data, ProtocolType.Udp, AddressFamily.InterNetworkV6, Port);

        Assert.Empty(Parse(new byte[4]));
        Assert.Throws<InvalidDataException>(() => Parse([1, 0, 0]));
        var table = new byte[8 + 176];
        table[0] = 2;
        Assert.Throws<InvalidDataException>(() => Parse(table));
        BinaryPrimitives.WriteUInt32LittleEndian(table, uint.MaxValue);
        Assert.Throws<InvalidDataException>(() => Parse(table));
    }
}
