using System.Buffers.Binary;
using System.Net;
using System.Text;
using global::TrackerChecker;
using Xunit;

namespace TrackerChecker.Tests;

public sealed class ProtocolRegressionTests
{
    [Fact]
    public void Http_UserAgentProductTokens_AreAllValid()
    {
        Assert.True(global::TrackerChecker.TrackerChecker.AreConfiguredUserAgentsValid());
    }

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("10.0.0.8", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("192.168.1.1", true)]
    [InlineData("169.254.169.254", true)]
    [InlineData("100.64.0.1", true)]
    [InlineData("224.0.0.1", true)]
    [InlineData("240.0.0.1", true)]
    [InlineData("192.0.0.9", true)]
    [InlineData("192.0.2.1", true)]
    [InlineData("192.88.99.1", true)]
    [InlineData("198.18.0.1", true)]
    [InlineData("198.51.100.1", true)]
    [InlineData("203.0.113.1", true)]
    [InlineData("::", true)]
    [InlineData("::1", true)]
    [InlineData("fc00::1", true)]
    [InlineData("fe80::1", true)]
    [InlineData("ff02::1", true)]
    [InlineData("64:ff9b::808:808", true)]
    [InlineData("2001::1", true)]
    [InlineData("2001:2::1", true)]
    [InlineData("2001:db8::1", true)]
    [InlineData("2002::1", true)]
    [InlineData("3fff::1", true)]
    [InlineData("::ffff:127.0.0.1", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("1.1.1.1", false)]
    [InlineData("2606:4700:4700::1111", false)]
    [InlineData("2001:4860:4860::8888", false)]
    public void Security_UnsafeTrackerDestinationRanges_AreRejected(string address, bool expected)
    {
        Assert.Equal(expected,
            global::TrackerChecker.TrackerChecker.IsUnsafeDestinationAddress(IPAddress.Parse(address)));
    }

    [Fact]
    public void Bencode_ValidAnnounceResponse_IsAccepted()
    {
        var response = Encoding.ASCII.GetBytes("d8:intervali180e5:peers0:e");

        Assert.True(global::TrackerChecker.TrackerChecker.BdecodeSimple(response));
    }

    [Fact]
    public void Bencode_AnnounceResponseWithoutPeers_IsAccepted()
    {
        // numwant=0 trackers may omit peers entirely while still accepting
        // the announce and returning a valid interval.
        var response = Encoding.ASCII.GetBytes("d8:intervali180ee");

        Assert.True(global::TrackerChecker.TrackerChecker.BdecodeSimple(response));
    }

    [Fact]
    public void Bencode_InvalidCompactPeerLength_IsRejected()
    {
        var response = Encoding.ASCII.GetBytes("d8:intervali180e5:peers1:xe");

        Assert.False(global::TrackerChecker.TrackerChecker.BdecodeSimple(response));
    }

    [Fact]
    public void Bencode_FailureReason_IsRejected()
    {
        var response = Encoding.ASCII.GetBytes(
            "d14:failure reason5:error8:intervali180e5:peers0:e");

        Assert.False(global::TrackerChecker.TrackerChecker.BdecodeSimple(response));
    }

    [Fact]
    public void Bencode_TrailingGarbage_IsRejected()
    {
        var response = Encoding.ASCII.GetBytes("d8:intervali180e5:peers0:ex");

        Assert.False(global::TrackerChecker.TrackerChecker.BdecodeSimple(response));
    }

    [Fact]
    public void Bencode_ExcessiveNesting_IsRejectedWithoutRecursionOverflow()
    {
        var response = Encoding.ASCII.GetBytes(
            "d5:peers" + new string('l', 80) + new string('e', 80) + "e");

        Assert.False(global::TrackerChecker.TrackerChecker.BdecodeSimple(response));
    }

    [Fact]
    public void UdpAnnounce_ActionThree_IsRejectedAsTrackerError()
    {
        var response = new byte[8 + 5];
        BinaryPrimitives.WriteUInt32BigEndian(response, 3);
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(4), 0x12345678);
        Encoding.ASCII.GetBytes("denied").AsSpan(0, 5).CopyTo(response.AsSpan(8));

        Assert.False(global::TrackerChecker.TrackerChecker.TryValidateUdpAnnounceResponse(
            response, 0x12345678, out var error));
        Assert.Contains("tracker error", error ?? string.Empty);
    }

    [Fact]
    public void UdpAnnounce_TransactionMismatch_IsRejected()
    {
        var response = new byte[20];
        BinaryPrimitives.WriteUInt32BigEndian(response, 1);
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(4), 10);

        Assert.False(global::TrackerChecker.TrackerChecker.TryValidateUdpAnnounceResponse(
            response, 11, out var error));
        Assert.Contains("transaction", error ?? string.Empty);
    }

    [Fact]
    public void UdpAnnounce_CompactPeerPayloadMustBeSixByteAligned()
    {
        var valid = new byte[20];
        BinaryPrimitives.WriteUInt32BigEndian(valid, 1);
        BinaryPrimitives.WriteUInt32BigEndian(valid.AsSpan(4), 10);
        BinaryPrimitives.WriteUInt32BigEndian(valid.AsSpan(8), 180);
        Assert.True(global::TrackerChecker.TrackerChecker.TryValidateUdpAnnounceResponse(
            valid, 10, out _));

        var invalid = new byte[21];
        BinaryPrimitives.WriteUInt32BigEndian(invalid, 1);
        BinaryPrimitives.WriteUInt32BigEndian(invalid.AsSpan(4), 10);
        BinaryPrimitives.WriteUInt32BigEndian(invalid.AsSpan(8), 180);
        Assert.False(global::TrackerChecker.TrackerChecker.TryValidateUdpAnnounceResponse(
            invalid, 10, out var error));
        Assert.Contains("payload", error ?? string.Empty);
    }

    [Fact]
    public void DohResponse_ValidQuestionAndARecord_ReturnsAddress()
    {
        var response = CreateDnsResponse(0xBEEF, "tracker.example", 1,
            new byte[] { 203, 0, 113, 7 });

        var addresses = global::TrackerChecker.TrackerChecker.ParseDnsResponse(
            response, 0xBEEF, "tracker.example", 1);

        Assert.Contains(IPAddress.Parse("203.0.113.7"), addresses);
    }

    [Fact]
    public void DohResponse_CnameChain_ResolvesFinalAddress()
    {
        var response = CreateDnsCnameResponse(
            0xBEEF, "tracker.example", "edge.example", 1, new byte[] { 203, 0, 113, 9 });

        var addresses = global::TrackerChecker.TrackerChecker.ParseDnsResponse(
            response, 0xBEEF, "tracker.example", 1);

        Assert.Contains(IPAddress.Parse("203.0.113.9"), addresses);
    }

    [Fact]
    public void DohResponse_MismatchedQuestion_IsRejected()
    {
        var response = CreateDnsResponse(0xBEEF, "other.example", 1,
            new byte[] { 203, 0, 113, 7 });

        Assert.Throws<InvalidDataException>(() =>
            global::TrackerChecker.TrackerChecker.ParseDnsResponse(
                response, 0xBEEF, "tracker.example", 1));
    }

    [Fact]
    public void DohResponse_MismatchedId_IsRejected()
    {
        var response = CreateDnsResponse(0xBEEF, "tracker.example", 1,
            new byte[] { 203, 0, 113, 7 });

        Assert.Throws<InvalidDataException>(() =>
            global::TrackerChecker.TrackerChecker.ParseDnsResponse(
                response, 0xCAFE, "tracker.example", 1));
    }

    [Fact]
    public void DohResponse_NxdomainIsNegativeAnswerNotAddress()
    {
        var response = CreateDnsResponse(0xBEEF, "missing.example", 1, null, rcode: 3);

        var addresses = global::TrackerChecker.TrackerChecker.ParseDnsResponse(
            response, 0xBEEF, "missing.example", 1);

        Assert.Empty(addresses);
    }

    [Fact]
    public void WebSocketAnnounce_ValidTrackerResponse_IsAccepted()
    {
        var response = Encoding.UTF8.GetBytes(
            """{"action":"announce","interval":120,"peers":[]}""");

        Assert.True(global::TrackerChecker.TrackerChecker.TryValidateWebSocketAnnounceResponse(
            response, out _));
    }

    [Fact]
    public void WebSocketAnnounce_FailureReason_IsRejected()
    {
        var response = Encoding.UTF8.GetBytes(
            """{"action":"announce","failure reason":"unregistered torrent"}""");

        Assert.False(global::TrackerChecker.TrackerChecker.TryValidateWebSocketAnnounceResponse(
            response, out var error));
        Assert.Contains("tracker error", error);
    }

    [Fact]
    public void WebSocketAnnounce_InvalidJson_IsRejected()
    {
        var response = Encoding.UTF8.GetBytes("{not-json");

        Assert.False(global::TrackerChecker.TrackerChecker.TryValidateWebSocketAnnounceResponse(
            response, out var error));
        Assert.Contains("invalid", error ?? string.Empty);
    }

    [Fact]
    public void UdpAnnounce_ZeroInterval_IsRejected()
    {
        var response = new byte[20];
        BinaryPrimitives.WriteUInt32BigEndian(response, 1);
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(4), 10);

        Assert.False(global::TrackerChecker.TrackerChecker.TryValidateUdpAnnounceResponse(
            response, 10, out var error));
        Assert.Contains("interval", error ?? string.Empty);
    }

    [Fact]
    public void WebSocketAnnounce_UnexpectedAction_IsRejected()
    {
        var response = Encoding.UTF8.GetBytes(
            """{"action":"scrape","interval":120,"peers":[]}""");

        Assert.False(global::TrackerChecker.TrackerChecker.TryValidateWebSocketAnnounceResponse(
            response, out var error));
        Assert.Contains("action", error ?? string.Empty);
    }

    [Fact]
    public void ProtocolClassification_RecognizesI2pHostnameWithAnnouncePath()
    {
        Assert.Equal("i2p", global::TrackerChecker.TrackerChecker.GetProtocolFromUrl(
            "http://tracker.i2p/announce"));
    }

    [Fact]
    public async Task ValidateTracker_RejectsInvalidAttemptCount()
    {
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            global::TrackerChecker.TrackerChecker.ValidateTrackerAsync(
                "http://tracker.example/announce", 0, CancellationToken.None));
    }

    [Fact]
    public void Cli_RejectsZeroWorkers()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => CliOptions.Parse(
            new[] { "-workers", "0" }));
    }

    [Fact]
    public void Cli_RejectsDoHEndpointWithoutPinnedBootstrap()
    {
        Assert.Throws<ArgumentException>(() => CliOptions.Parse(
            new[] { "-doh-servers", "https://resolver.example/dns-query" }));
    }

    private static byte[] CreateDnsCnameResponse(
        ushort id, string host, string target, ushort type, byte[] address)
    {
        using var stream = new MemoryStream();
        WriteUInt16(stream, id);
        WriteUInt16(stream, 0x8180);
        WriteUInt16(stream, 1);
        WriteUInt16(stream, 2);
        WriteUInt16(stream, 0);
        WriteUInt16(stream, 0);

        WriteDnsName(stream, host);
        WriteUInt16(stream, type);
        WriteUInt16(stream, 1);

        stream.WriteByte(0xC0);
        stream.WriteByte(0x0C);
        WriteUInt16(stream, 5);
        WriteUInt16(stream, 1);
        WriteUInt32(stream, 60);
        using var targetStream = new MemoryStream();
        WriteDnsName(targetStream, target);
        var targetBytes = targetStream.ToArray();
        WriteUInt16(stream, (ushort)targetBytes.Length);
        var targetOffset = (ushort)stream.Position;
        stream.Write(targetBytes);

        stream.WriteByte((byte)(0xC0 | (targetOffset >> 8)));
        stream.WriteByte((byte)targetOffset);
        WriteUInt16(stream, type);
        WriteUInt16(stream, 1);
        WriteUInt32(stream, 60);
        WriteUInt16(stream, (ushort)address.Length);
        stream.Write(address);

        return stream.ToArray();
    }

    private static byte[] CreateDnsResponse(
        ushort id, string host, ushort type, byte[]? address, int rcode = 0)
    {
        using var stream = new MemoryStream();
        WriteUInt16(stream, id);
        WriteUInt16(stream, (ushort)(0x8180 | rcode));
        WriteUInt16(stream, 1);
        WriteUInt16(stream, (ushort)(address is null ? 0 : 1));
        WriteUInt16(stream, 0);
        WriteUInt16(stream, 0);

        WriteDnsName(stream, host);
        WriteUInt16(stream, type);
        WriteUInt16(stream, 1);

        if (address is not null)
        {
            stream.WriteByte(0xC0);
            stream.WriteByte(0x0C);
            WriteUInt16(stream, type);
            WriteUInt16(stream, 1);
            WriteUInt32(stream, 60);
            WriteUInt16(stream, (ushort)address.Length);
            stream.Write(address);
        }

        return stream.ToArray();
    }

    private static void WriteDnsName(Stream stream, string host)
    {
        foreach (var label in host.Split('.'))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            stream.WriteByte((byte)bytes.Length);
            stream.Write(bytes);
        }
        stream.WriteByte(0);
    }

    private static void WriteUInt16(Stream stream, ushort value)
    {
        Span<byte> bytes = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
        stream.Write(bytes);
    }

    private static void WriteUInt32(Stream stream, uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        stream.Write(bytes);
    }
}
