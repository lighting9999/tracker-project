using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Threading.Channels;
using System.Threading.RateLimiting;
using System.Web;

namespace TrackerChecker;

public static class TrackerChecker
{
    public const string StatusAlive = "ALIVE";
    public const string StatusDead = "DEAD";
    public const string StatusInvalid = "INVALID";
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(10);
    public const int DefaultWorkers = 1000;
    public const int DefaultRetries = 1;

    // ---------- ANSI 颜色 ----------
    private const string Reset = "\u001b[0m";
    private const string Red = "\u001b[31m";
    private const string Green = "\u001b[32m";
    private const string Yellow = "\u001b[33m";
    private const string Blue = "\u001b[34m";
    private const string Magenta = "\u001b[35m";
    private const string Cyan = "\u001b[36m";
    private const string Gray = "\u001b[90m";

    // ---------- 全局状态 ----------
    private static readonly Regex TrackerRe = new(
        @"(?i)(https?|udp|wss?)://[^\s,]+?/announce[^\s,]*",
        RegexOptions.Compiled);

    private static readonly ConcurrentDictionary<string, DnsCacheEntry> DnsCache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly TimeSpan DnsCacheTtl = TimeSpan.FromMinutes(100);
    private static readonly TimeSpan DnsNegativeTtl = TimeSpan.FromSeconds(2);
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> DnsSingleflight = new(StringComparer.OrdinalIgnoreCase);

    public static bool Compact0Fallback { get; set; }
    public static bool InsecureSkip { get; set; }
    public static List<string> DoHServers { get; set; } = new()
    {
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query",
        "https://doh.dns.sb/dns-query",
    };
    public static TimeSpan DnsTimeout { get; set; } = TimeSpan.FromSeconds(5);
    public static RateLimiter? RateLimiter { get; set; }
    public static string? HostsFilePath { get; set; }
    public static bool UseSam { get; set; }
    public static string SamHost { get; set; } = "127.0.0.1:7656";
    public static Socks5Options? Socks5Proxy { get; set; }

    private static readonly ConcurrentDictionary<string, List<string>> HostsMap = new(StringComparer.OrdinalIgnoreCase);
    private static readonly string PeerIdPrefix = "-RS0001-" + RandomNumeric(12);
    private static readonly string[] UserAgents =
    {
        "qBittorrent/4.6.0", "Transmission/3.00", "uTorrent/2210 (25302)",
        "BitTorrent/7.10.5", "Deluge/2.0.3", "aria2/1.36.0", "libtorrent/1.2.18.0"
    };

    private static readonly ConcurrentDictionary<string, HttpClient> HttpClientCache = new();
    private static readonly object HttpWarmLock = new();
    private static bool _httpWarmed;

    private static readonly IReadOnlyDictionary<string, IPAddress[]> DohBootstrapAddresses =
        new Dictionary<string, IPAddress[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["cloudflare-dns.com"] = new[] { IPAddress.Parse("1.1.1.1"), IPAddress.Parse("1.0.0.1") },
            ["dns.google"] = new[] { IPAddress.Parse("8.8.8.8"), IPAddress.Parse("8.8.4.4") },
            ["doh.dns.sb"] = new[] { IPAddress.Parse("185.222.222.222"), IPAddress.Parse("45.11.45.11") },
        };

    private static readonly HttpClient DohHttpClient;

    // 日志 channel
    private static readonly Channel<string> LogCh = Channel.CreateBounded<string>(
        new BoundedChannelOptions(100_000)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
        });
    private static Task? _logTask;
    private static readonly object LogLock = new();
    private static long _droppedLogCount;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    // ---------- 静态构造 ----------
    static TrackerChecker()
    {
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromSeconds(5),
            AutomaticDecompression = DecompressionMethods.All,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            EnableMultipleHttp2Connections = true,
            SslOptions = new SslClientAuthenticationOptions
            {
                // DoH TLS validation is always strict, even when -insecure is used
                // for testing tracker endpoints.
                RemoteCertificateValidationCallback = (_, _, _, errors) =>
                    errors == SslPolicyErrors.None,
            },
        };

        // Bootstrap IPs are pinned for the configured resolvers. The DoH endpoint
        // hostname is still used for TLS SNI and certificate-name validation.
        handler.ConnectCallback = async (context, ct) =>
        {
            var host = context.DnsEndPoint.Host;
            var port = context.DnsEndPoint.Port;
            IPAddress[] candidates;

            if (IPAddress.TryParse(host, out var literal))
                candidates = new[] { literal };
            else if (DohBootstrapAddresses.TryGetValue(host, out var pinned))
                candidates = pinned;
            else
                throw new IOException($"No pinned DoH bootstrap IP is configured for '{host}'.");

            Exception? lastError = null;
            foreach (var ip in candidates)
            {
                var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
                {
                    NoDelay = true,
                };
                try
                {
                    await socket.ConnectAsync(new IPEndPoint(ip, port), ct);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch (Exception ex)
                {
                    lastError = ex;
                    socket.Dispose();
                    if (ct.IsCancellationRequested) throw;
                }
            }

            throw new IOException($"Unable to connect to DoH endpoint {host}:{port} using its pinned bootstrap IPs.", lastError);
        };

        DohHttpClient = new HttpClient(handler, disposeHandler: true)
        {
            Timeout = Timeout.InfiniteTimeSpan,
            DefaultRequestVersion = HttpVersion.Version20,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
        };
    }

    // ==================================================================
    //  类型
    // ==================================================================
    public sealed record CheckResult(
        string Url, string Status, long? PingMs, bool? SupportsIPv4, bool? SupportsIPv6);

    public sealed record TrackerEntry(
        string Url, string Status, string Protocol, long? PingMs, bool? SupportsIPv4, bool? SupportsIPv6);

    public sealed class ProtocolStats
    {
        public int Http { get; set; }
        public int Https { get; set; }
        public int Udp { get; set; }
        public int Wss { get; set; }
        public int WebRtc { get; set; }
        public int I2P { get; set; }
        public int Dns { get; set; }
        public double HttpPct { get; set; }
        public double HttpsPct { get; set; }
        public double UdpPct { get; set; }
        public double WssPct { get; set; }
    }

    public sealed class FrontendData
    {
        public int Total { get; set; }
        public int AliveCount { get; set; }
        public int DeadCount { get; set; }
        public int InvalidCount { get; set; }
        public double UptimePct { get; set; }
        public ProtocolStats Protocols { get; set; } = new();
        public List<TrackerEntry> Trackers { get; set; } = new();
        public double AvgPingMs { get; set; }
        public long MinPingMs { get; set; }
        public long MaxPingMs { get; set; }
    }

    public sealed class TrackerHistory
    {
        public ulong Checks;
        public ulong AliveChecks;
        public long FirstSeenTs;
        public long FirstAliveTs;
        public long LastSeenTs;
        public long LastAliveTs;
        public long StreakAliveStartTs;
    }

    private sealed record DnsCacheEntry(string[] Addrs, DateTime Ts, bool IsErr);

    public sealed class Socks5Options
    {
        public string Host = "";
        public int Port;
        public string? Username;
        public string? Password;
    }

    // ==================================================================
    //  彩色日志
    // ==================================================================
    private static void EnsureLogTask()
    {
        if (_logTask is not null) return;
        lock (LogLock)
        {
            if (_logTask is not null) return;
            _logTask = Task.Run(async () =>
            {
                await foreach (var line in LogCh.Reader.ReadAllAsync())
                    Console.Write(line);
            });
        }
    }

    private static void Emit(string raw)
    {
        if (!LogCh.Writer.TryWrite(raw + "\n"))
            Interlocked.Increment(ref _droppedLogCount);
    }

    private static void LogTag(string color, string tag, string msg)
        => Emit($"{color}[{tag}]{Reset} {msg}");

    private static void LogBoot(string m) => LogTag(Magenta, "BOOT", m);
    private static void LogInput(string m) => LogTag(Cyan, "INPUT", m);
    private static void LogDns(string m) => LogTag(Blue, "DNS", m);
    private static void LogDnsOk(string m) => LogTag(Green, "DNS", m);
    private static void LogDoh(string m) => LogTag(Magenta, "DOH", m);
    private static void LogCache(string m) => LogTag(Gray, "CACHE", m);
    private static void LogHttp(string m) => LogTag(Cyan, "HTTP", m);
    private static void LogUdp(string m) => LogTag(Yellow, "UDP", m);
    private static void LogWss(string m) => LogTag(Green, "WSS", m);
    private static void LogSam(string m) => LogTag(Magenta, "SAM", m);
    private static void LogSocks(string m) => LogTag(Gray, "SOCKS5", m);
    private static void LogWarn(string m) => LogTag(Yellow, "WARN", m);
    private static void LogErr(string m) => LogTag(Red, "ERR", m);
    private static void LogMerge(string m) => LogTag(Green, "MERGE", m);

    private static void LogResult(string url, string status, long? ping, bool? v4, bool? v6)
    {
        var color = status switch
        {
            StatusAlive => Green,
            StatusDead => Red,
            _ => Yellow,
        };
        var pingText = ping is not null ? $" {ping}ms" : "";
        var vText = (v4, v6) switch
        {
            (true, true) => " v4+v6",
            (true, _) => " v4",
            (_, true) => " v6",
            _ => "",
        };
        Emit($"{color}[{status,-7}]{Reset} {url}{pingText}{vText}");
    }

    public static async Task FlushLogAsync()
    {
        EnsureLogTask();
        LogCh.Writer.TryComplete();
        if (_logTask is not null) await _logTask;
        var dropped = Interlocked.Read(ref _droppedLogCount);
        if (dropped > 0)
            Console.Error.WriteLine($"[WARN] dropped {dropped} log lines because the bounded log queue was full.");
    }

    // ==================================================================
    //  基础工具
    // ==================================================================
    private static string RandomNumeric(int n)
    {
        const string digits = "0123456789";
        var chars = new char[n];
        for (int i = 0; i < n; i++)
            chars[i] = digits[Random.Shared.Next(digits.Length)];
        return new string(chars);
    }

    private static int RandomInt(int min, int max) => Random.Shared.Next(min, max);
    private static string RandomUa() => UserAgents[RandomInt(0, UserAgents.Length)];

    internal static bool AreConfiguredUserAgentsValid()
    {
        foreach (var value in UserAgents)
        {
            using var request = new HttpRequestMessage();
            try { request.Headers.UserAgent.ParseAdd(value); }
            catch (FormatException) { return false; }
            if (request.Headers.UserAgent.Count == 0) return false;
        }
        return true;
    }

    public static string ParseTrackerLine(string line)
    {
        line = line.Trim();
        if (line.StartsWith('[') && line.Contains("](") && line.EndsWith(')'))
        {
            var idx = line.IndexOf("](", StringComparison.Ordinal);
            return line[(idx + 2)..^1];
        }
        return line;
    }

    private static string CollapsePathSlashes(string path)
    {
        var sb = new StringBuilder(path.Length);
        bool prevSlash = false;
        foreach (var ch in path)
        {
            if (ch == '/')
            {
                if (!prevSlash) sb.Append(ch);
                prevSlash = true;
            }
            else
            {
                sb.Append(ch);
                prevSlash = false;
            }
        }
        return sb.Length == 0 ? "/" : sb.ToString();
    }

    public static (string? Normalized, string? Error) NormalizeTrackerUrl(string raw)
    {
        var candidate = raw.Trim('"', '\'', '<', '>', '[', ']', '(', ')', '{', '}', ';', ',', '.');
        if (!Uri.TryCreate(candidate, UriKind.Absolute, out var u))
            return (null, "invalid url");

        var scheme = u.Scheme.ToLowerInvariant();
        if (scheme is not ("http" or "https" or "udp" or "wss" or "ws"))
            return (null, "unsupported scheme");

        var host = u.Host;
        if (string.IsNullOrEmpty(host)) return (null, "no host");
        if (!string.IsNullOrEmpty(u.UserInfo)) return (null, "tracker URL must not contain credentials");

        var normalizedPath = CollapsePathSlashes(u.AbsolutePath);
        if (!(normalizedPath.EndsWith("/announce", StringComparison.OrdinalIgnoreCase) ||
              normalizedPath.EndsWith("/announce.php", StringComparison.OrdinalIgnoreCase) ||
              normalizedPath.EndsWith("/announce.jsp", StringComparison.OrdinalIgnoreCase) ||
              normalizedPath.EndsWith("/announce.aspx", StringComparison.OrdinalIgnoreCase)))
            return (null, "path must be related to /announce");

        var builder = new UriBuilder(u) { Path = normalizedPath, Fragment = "" };
        if ((scheme == "http" && u.Port == 80) || (scheme == "https" && u.Port == 443))
            builder.Port = -1;

        return (builder.Uri.AbsoluteUri, null);
    }

    private static byte[]? InfoHashBytes(string? hashStr)
    {
        if (string.IsNullOrEmpty(hashStr) || hashStr.Length != 40) return null;
        try { return Convert.FromHexString(hashStr); }
        catch { return null; }
    }

    private static string NextInfoHash() =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(20)).ToLowerInvariant();

    // ==================================================================
    //  hosts / DNS
    // ==================================================================
    public static void LoadHostsFile()
    {
        HostsMap.Clear();
        var path = HostsFilePath;
        if (string.IsNullOrEmpty(path))
        {
            path = OperatingSystem.IsWindows()
                ? @"C:\Windows\System32\drivers\etc\hosts"
                : "/etc/hosts";
        }

        int count = 0;
        try
        {
            foreach (var rawLine in File.ReadLines(path))
            {
                var line = rawLine;
                var hashIdx = line.IndexOf('#');
                if (hashIdx >= 0) line = line[..hashIdx];
                line = line.Trim();
                if (line.Length == 0) continue;

                var fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length < 2) continue;

                var ip = fields[0];
                for (int i = 1; i < fields.Length; i++)
                {
                    var host = fields[i].ToLowerInvariant();
                    HostsMap.AddOrUpdate(host,
                        _ => new List<string> { ip },
                        (_, list) => { lock (list) list.Add(ip); return list; });
                    count++;
                }
            }
            LogBoot($"hosts 文件已加载: {path}（{count} 条记录）");
        }
        catch (Exception ex)
        {
            LogWarn($"hosts 文件读取失败: {path} ({ex.Message})");
        }
    }

    public static bool GetDns(string host, out string[] addrs)
    {
        if (DnsCache.TryGetValue(host, out var entry))
        {
            var age = DateTime.UtcNow - entry.Ts;
            if (entry.IsErr)
            {
                // Preserve the short-lived resolver-failure entry so the next
                // CachedLookupAsync caller observes it instead of immediately
                // launching another burst of DoH requests.
                if (age < DnsNegativeTtl)
                {
                    addrs = Array.Empty<string>();
                    return false;
                }
            }
            else
            {
                var ttl = entry.Addrs.Length == 0 ? DnsNegativeTtl : DnsCacheTtl;
                if (age < ttl)
                {
                    addrs = entry.Addrs;
                    return true;
                }
            }
            DnsCache.TryRemove(host, out _);
        }
        addrs = Array.Empty<string>();
        return false;
    }

    /// <summary>
    /// Resolve tracker hosts using the local hosts file first, then HTTPS-only DoH.
    /// No UDP/53 or operating-system DNS fallback is permitted.
    /// </summary>
    public static async Task<IPAddress[]> LookupIpWithHostsAsync(string host, CancellationToken ct)
    {
        var literalHost = host.Trim('[', ']');
        if (IPAddress.TryParse(literalHost, out var literal))
            return new[] { literal };

        if (HostsMap.TryGetValue(host, out var ipStrings))
        {
            var ips = ipStrings
                .Select(s => IPAddress.TryParse(s, out var ip) ? ip : null)
                .Where(ip => ip is not null)
                .Cast<IPAddress>()
                .ToArray();
            if (ips.Length > 0)
            {
                LogDnsOk($"{host} -> {string.Join(",", ips.Select(i => i.ToString()))} (hosts)");
                return ips;
            }
        }

        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            host.Equals("localhost.", StringComparison.OrdinalIgnoreCase))
            return new[] { IPAddress.IPv6Loopback, IPAddress.Loopback };

        var (resolved, success) = await DohLookupAsync(host, ct);
        if (success)
        {
            LogDnsOk($"{host} -> {(resolved.Length == 0 ? "NXDOMAIN/NODATA" : string.Join(",", resolved.Select(i => i.ToString())))} (DoH)");
            return resolved;
        }

        var message = $"所有 DoH 服务器均失败，拒绝回退到 UDP/System DNS: {host}";
        LogDoh(message);
        throw new IOException(message);
    }

    // ---------- DoH ----------
    private static async Task<(IPAddress[] Ips, bool Success)> DohLookupAsync(string host, CancellationToken ct)
    {
        var servers = DoHServers.ToArray();
        if (servers.Length == 0) return (Array.Empty<IPAddress>(), false);

        foreach (var server in servers)
        {
            using var serverCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            serverCts.CancelAfter(TimeSpan.FromSeconds(2));
            try
            {
                LogDoh($"查询 {host} via {server}");
                var ips = await DohQueryAsync(server, host, serverCts.Token, ct);
                return (ips, true);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                LogDoh($"✗ {server} 查询 {host} 失败: {ex.Message}");
            }
        }
        return (Array.Empty<IPAddress>(), false);
    }

    private static async Task<IPAddress[]> DohQueryAsync(
        string server, string host, CancellationToken ct, CancellationToken globalCt)
    {
        var id = (ushort)Random.Shared.Next(0, 1 << 16);
        var qa = BuildDnsQuery(host, 1, id);
        var qa6 = BuildDnsQuery(host, 28, id);

        var taskA = SendDohQueryAsync(server, qa, id, host, 1, ct);
        var taskAaaa = SendDohQueryAsync(server, qa6, id, host, 28, ct);

        try { await Task.WhenAll(taskA, taskAaaa); }
        catch { /* Inspect both results below; one address family may still succeed. */ }

        if (globalCt.IsCancellationRequested)
            throw new OperationCanceledException(globalCt);

        var results = new List<IPAddress>();
        Exception? lastError = null;
        if (taskA.Status == TaskStatus.RanToCompletion)
            results.AddRange(taskA.Result);
        else if (taskA.Exception is { } aError)
            lastError = aError.GetBaseException();
        else if (taskA.IsCanceled)
            lastError = new OperationCanceledException("DoH A query was canceled unexpectedly.");

        if (taskAaaa.Status == TaskStatus.RanToCompletion)
            results.AddRange(taskAaaa.Result);
        else if (taskAaaa.Exception is { } aaaaError)
            lastError ??= aaaaError.GetBaseException();
        else if (taskAaaa.IsCanceled)
            lastError ??= new OperationCanceledException("DoH AAAA query was canceled unexpectedly.");

        if (results.Count == 0 && lastError is not null)
            throw lastError;
        return results.Distinct().ToArray();
    }

    private static async Task<List<IPAddress>> SendDohQueryAsync(
        string server, byte[] query, ushort expectedId, string expectedHost, ushort expectedType, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, server)
        {
            Content = new ByteArrayContent(query),
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
        };
        req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

        using var resp = await DohHttpClient.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        if (!string.Equals(resp.Content.Headers.ContentType?.MediaType, "application/dns-message", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException($"Unexpected DoH content type: {resp.Content.Headers.ContentType}");
        if (resp.Content.Headers.ContentLength is > 65535)
            throw new InvalidDataException("DoH DNS response exceeded the 65535-byte DNS message limit.");

        await using var responseStream = await resp.Content.ReadAsStreamAsync(ct);
        using var bufferStream = new MemoryStream();
        var buffer = new byte[4096];
        while (true)
        {
            var read = await responseStream.ReadAsync(buffer, ct);
            if (read == 0) break;
            if (bufferStream.Length + read > 65535)
                throw new InvalidDataException("DoH DNS response exceeded the 65535-byte DNS message limit.");
            bufferStream.Write(buffer, 0, read);
        }
        return ParseDnsResponse(bufferStream.ToArray(), expectedId, expectedHost, expectedType);
    }

    // ---------- DNS wire format ----------
    private static byte[] BuildDnsQuery(string hostname, ushort qtype, ushort id)
    {
        using var ms = new MemoryStream(64);
        Span<byte> header = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header, id);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..], 0x0100);
        BinaryPrimitives.WriteUInt16BigEndian(header[4..], 1);
        BinaryPrimitives.WriteUInt16BigEndian(header[6..], 0);
        BinaryPrimitives.WriteUInt16BigEndian(header[8..], 0);
        BinaryPrimitives.WriteUInt16BigEndian(header[10..], 0);
        ms.Write(header);

        var asciiHostname = new IdnMapping().GetAscii(hostname.TrimEnd('.'));
        var labels = asciiHostname.Split('.');
        if (labels.Length == 0 || labels.Any(label => label.Length is 0 or > 63) ||
            Encoding.ASCII.GetByteCount(asciiHostname) > 253)
            throw new ArgumentException($"invalid DNS hostname: {hostname}");

        foreach (var label in labels)
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0);

        Span<byte> qtail = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(qtail, qtype);
        BinaryPrimitives.WriteUInt16BigEndian(qtail[2..], 1);
        ms.Write(qtail);

        return ms.ToArray();
    }

    internal static List<IPAddress> ParseDnsResponse(
        ReadOnlySpan<byte> response, ushort expectedId, string expectedHost, ushort expectedType)
    {
        if (response.Length < 12)
            throw new InvalidDataException("DNS response is shorter than the 12-byte header.");

        var id = BinaryPrimitives.ReadUInt16BigEndian(response);
        if (id != expectedId)
            throw new InvalidDataException("DNS response ID does not match the query.");

        var flags = BinaryPrimitives.ReadUInt16BigEndian(response[2..]);
        if ((flags & 0x7800) != 0)
            throw new InvalidDataException("DNS response has an unexpected opcode.");
        if ((flags & 0x8000) == 0)
            throw new InvalidDataException("DNS packet is not marked as a response.");
        if ((flags & 0x0200) != 0)
            throw new InvalidDataException("Truncated DNS response received over DoH.");

        var rcode = flags & 0x000F;
        if (rcode != 0 && rcode != 3)
            throw new IOException($"DoH resolver returned DNS RCODE={rcode}.");

        var qdcount = BinaryPrimitives.ReadUInt16BigEndian(response[4..]);
        var ancount = BinaryPrimitives.ReadUInt16BigEndian(response[6..]);
        if (qdcount != 1)
            throw new InvalidDataException("DNS response must echo exactly one question.");

        int pos = 12;
        var questionName = ReadDnsName(response, ref pos);
        if (pos < 0 || pos + 4 > response.Length)
            throw new InvalidDataException("Malformed DNS question section.");
        var questionType = BinaryPrimitives.ReadUInt16BigEndian(response[pos..]);
        var questionClass = BinaryPrimitives.ReadUInt16BigEndian(response[(pos + 2)..]);
        pos += 4;
        var expectedAsciiHost = new IdnMapping().GetAscii(expectedHost.TrimEnd('.'));
        if (!string.Equals(questionName, expectedAsciiHost, StringComparison.OrdinalIgnoreCase) ||
            questionType != expectedType || questionClass != 1)
            throw new InvalidDataException("DNS response question does not match the request.");
        if (rcode == 3)
            return new List<IPAddress>();

        var addressRecords = new Dictionary<string, List<IPAddress>>(StringComparer.OrdinalIgnoreCase);
        var aliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < ancount; i++)
        {
            var owner = ReadDnsName(response, ref pos);
            if (pos < 0 || pos + 10 > response.Length)
                throw new InvalidDataException("Malformed DNS answer header.");

            var type = BinaryPrimitives.ReadUInt16BigEndian(response[pos..]);
            var recordClass = BinaryPrimitives.ReadUInt16BigEndian(response[(pos + 2)..]);
            var rdlen = BinaryPrimitives.ReadUInt16BigEndian(response[(pos + 8)..]);
            pos += 10;
            if (rdlen > response.Length - pos)
                throw new InvalidDataException("Malformed DNS answer payload.");

            var rdataEnd = pos + rdlen;
            if (recordClass == 1 && type == 5)
            {
                var cnamePos = pos;
                var cname = ReadDnsName(response, ref cnamePos);
                if (cnamePos < 0 || cnamePos != rdataEnd)
                    throw new InvalidDataException("Malformed DNS CNAME record.");
                aliases[owner] = cname;
            }
            else if (recordClass == 1 && type == 1)
            {
                if (rdlen != 4)
                    throw new InvalidDataException("Malformed DNS A record length.");
                if (!addressRecords.TryGetValue(owner, out var ownerAddressesA))
                    addressRecords[owner] = ownerAddressesA = new List<IPAddress>();
                ownerAddressesA.Add(new IPAddress(response.Slice(pos, 4)));
            }
            else if (recordClass == 1 && type == 28)
            {
                if (rdlen != 16)
                    throw new InvalidDataException("Malformed DNS AAAA record length.");
                if (!addressRecords.TryGetValue(owner, out var ownerAddressesAaaa))
                    addressRecords[owner] = ownerAddressesAaaa = new List<IPAddress>();
                ownerAddressesAaaa.Add(new IPAddress(response.Slice(pos, 16)));
            }
            pos = rdataEnd;
        }

        var ips = new List<IPAddress>();
        var currentName = expectedAsciiHost;
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var depth = 0; depth < 16 && visited.Add(currentName); depth++)
        {
            if (addressRecords.TryGetValue(currentName, out var found))
                ips.AddRange(found.Where(ip => (expectedType == 1 && ip.AddressFamily == AddressFamily.InterNetwork) ||
                                               (expectedType == 28 && ip.AddressFamily == AddressFamily.InterNetworkV6)));
            if (!aliases.TryGetValue(currentName, out var nextName)) break;
            currentName = nextName;
        }
        return ips;
    }

    private static string ReadDnsName(ReadOnlySpan<byte> data, ref int pos)
    {
        var labels = new List<string>();
        var cursor = pos;
        var resume = -1;
        var jumps = 0;
        var wireLength = 1;
        while (cursor < data.Length)
        {
            var len = data[cursor];
            if (len == 0)
            {
                pos = resume >= 0 ? resume : cursor + 1;
                return string.Join(".", labels);
            }
            if ((len & 0xC0) == 0xC0)
            {
                if (cursor + 1 >= data.Length) { pos = -1; return string.Empty; }
                var pointer = ((len & 0x3F) << 8) | data[cursor + 1];
                if (pointer >= data.Length || ++jumps > 16) { pos = -1; return string.Empty; }
                if (resume < 0) resume = cursor + 2;
                cursor = pointer;
                continue;
            }
            if ((len & 0xC0) != 0 || len > 63 || cursor + 1 + len > data.Length)
            { pos = -1; return string.Empty; }
            wireLength += 1 + len;
            if (wireLength > 255) { pos = -1; return string.Empty; }
            labels.Add(Encoding.ASCII.GetString(data.Slice(cursor + 1, len)));
            cursor += 1 + len;
        }
        pos = -1;
        return string.Empty;
    }

    // ---------- DNS 缓存 + 单飞 ----------
    private static async Task<IPAddress[]> CachedLookupAsync(string host, CancellationToken ct)
    {
        if (DnsCache.TryGetValue(host, out var cached))
        {
            if (cached.IsErr)
            {
                if (DateTime.UtcNow - cached.Ts < DnsNegativeTtl)
                    throw new InvalidOperationException($"cached DNS error for {host}");
                DnsCache.TryRemove(host, out _);
            }
            else
            {
                var ttl = cached.Addrs.Length == 0 ? DnsNegativeTtl : DnsCacheTtl;
                if (DateTime.UtcNow - cached.Ts < ttl)
                {
                    LogCache($"hit {host} -> {string.Join(",", cached.Addrs)}");
                    return cached.Addrs.Select(IPAddress.Parse).ToArray();
                }
                DnsCache.TryRemove(host, out _);
            }
        }

        var gate = DnsSingleflight.GetOrAdd(host, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct);
        try
        {
            if (DnsCache.TryGetValue(host, out cached))
            {
                var age = DateTime.UtcNow - cached.Ts;
                if (cached.IsErr && age < DnsNegativeTtl)
                    throw new InvalidOperationException($"cached DNS error for {host}");
                var ttl = cached.Addrs.Length == 0 ? DnsNegativeTtl : DnsCacheTtl;
                if (!cached.IsErr && age < ttl)
                {
                    LogCache($"hit (singleflight) {host} -> {string.Join(",", cached.Addrs)}");
                    return cached.Addrs.Select(IPAddress.Parse).ToArray();
                }
                DnsCache.TryRemove(host, out _);
            }

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linked.CancelAfter(DnsTimeout);
            IPAddress[] ips;
            try
            {
                ips = await LookupIpWithHostsAsync(host, linked.Token);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // Resolver outages/timeouts are cached separately from valid
                // negative DNS answers, with a short retry window.
                DnsCache[host] = new DnsCacheEntry(Array.Empty<string>(), DateTime.UtcNow, true);
                throw;
            }

            if (ips.Length == 0)
            {
                // Valid NXDOMAIN/NODATA is a short-lived negative answer,
                // not a DoH resolver outage.
                DnsCache[host] = new DnsCacheEntry(Array.Empty<string>(), DateTime.UtcNow, false);
                return Array.Empty<IPAddress>();
            }

            var addrs = ips.Select(ip => ip.ToString()).ToArray();
            DnsCache[host] = new DnsCacheEntry(addrs, DateTime.UtcNow, false);
            return ips;
        }
        finally
        {
            gate.Release();
        }
    }

    internal static bool IsUnsafeDestinationAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();

        if (IPAddress.IsLoopback(address) ||
            address.Equals(IPAddress.Any) ||
            address.Equals(IPAddress.IPv6Any) ||
            address.IsIPv6LinkLocal ||
            address.IsIPv6SiteLocal ||
            address.IsIPv6UniqueLocal ||
            address.IsIPv6Multicast)
            return true;

        var bytes = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            // Only global-unicast 2000::/3 addresses are eligible. This
            // excludes unspecified, loopback, ULA, link-local, multicast,
            // IPv4 translation/embedding and other non-global address space.
            if ((bytes[0] & 0xE0) != 0x20)
                return true;

            // IANA special-purpose IPv6 ranges within 2000::/3:
            // 2001::/23 (protocol assignments, Teredo, ORCHID, documentation),
            // 2002::/16 (6to4), and 3fff::/20 (documentation).
            if ((bytes[0] == 0x20 && bytes[1] == 0x01 && (bytes[2] & 0xfe) == 0) ||
                (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == 0xb8) ||
                (bytes[0] == 0x20 && bytes[1] == 0x02) ||
                (bytes[0] == 0x3f && bytes[1] == 0xff && (bytes[2] & 0xf0) == 0))
                return true;

            return false;
        }

        if (address.AddressFamily != AddressFamily.InterNetwork)
            return true;

        var a = bytes[0];
        var b = bytes[1];
        var third = bytes[2];

        // IPv4 special-purpose ranges: this deliberately blocks the complete
        // 192.0.0.0/24 and 198.51.100.0/24 ranges, not just selected hosts.
        return a == 0 || a == 10 || a == 127 ||
               (a == 100 && b >= 64 && b <= 127) ||
               (a == 169 && b == 254) ||
               (a == 172 && b >= 16 && b <= 31) ||
               (a == 192 && (b == 0 || b == 168)) ||
               (a == 192 && b == 88 && third == 99) ||
               (a == 198 && (b == 18 || b == 19 || (b == 51 && third == 100))) ||
               (a == 203 && b == 0 && third == 113) ||
               a >= 224;
    }

    private static async Task<Stream> ConnectWithDnsAsync(
        string host, int port, bool ipv4Only, bool ipv6Only, CancellationToken ct)
    {
        var ips = await CachedLookupAsync(host, ct);
        var candidates = ips.Where(ip =>
            !IsUnsafeDestinationAddress(ip) &&
            (ipv4Only ? ip.AddressFamily == AddressFamily.InterNetwork :
             ipv6Only ? ip.AddressFamily == AddressFamily.InterNetworkV6 :
             true)).ToArray();

        if (candidates.Length == 0)
            throw new InvalidOperationException($"no suitable public IP address for {host}");

        Exception? lastError = null;
        foreach (var target in candidates)
        {
            var socket = new Socket(target.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                LogDns($"连接 {target}:{port} (from {host})");
                await socket.ConnectAsync(new IPEndPoint(target, port), ct);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                socket.Dispose();
                throw;
            }
            catch (Exception ex)
            {
                lastError = ex;
                socket.Dispose();
            }
        }

        throw new IOException($"Unable to connect to {host}:{port} using {candidates.Length} resolved address(es).", lastError);
    }

    // ==================================================================
    //  HTTP 客户端
    // ==================================================================
    private static void WarmTransport()
    {
        lock (HttpWarmLock)
        {
            if (_httpWarmed) return;
            _httpWarmed = true;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                using var handler = CreateHandler(false, false);
                using var client = new HttpClient(handler) { Timeout = DefaultTimeout };
                using var req = new HttpRequestMessage(HttpMethod.Head, "https://1.1.1.1");
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                using var resp = await client.SendAsync(req, cts.Token);
                LogHttp("预热完成");
            }
            catch (Exception ex) { LogWarn($"HTTP 预热失败: {ex.Message}"); }
        });
    }

    private static SocketsHttpHandler CreateHandler(bool ipv4Only, bool ipv6Only)
    {
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = DefaultTimeout,
            AutomaticDecompression = DecompressionMethods.All,
            MaxConnectionsPerServer = 200,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        };

        if (InsecureSkip)
        {
            handler.SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
            };
        }

        handler.ConnectCallback = async (context, ct) =>
        {
            var host = context.DnsEndPoint.Host;
            var port = context.DnsEndPoint.Port;

            if (IsI2pHost(host))
            {
                if (UseSam) return await GetSamConnectionAsync(host, port, ct);
                if (Socks5Proxy is not null) return await Socks5ConnectAsync(Socks5Proxy, host, port, ct);
            }

            if (Socks5Proxy is not null)
                return await Socks5ConnectTrackerAsync(Socks5Proxy, host, port, ipv4Only, ipv6Only, ct);

            return await ConnectWithDnsAsync(host, port, ipv4Only, ipv6Only, ct);
        };

        return handler;
    }

    private static HttpClient GetHttpClient(bool ipv4Only, bool ipv6Only)
    {
        WarmTransport();
        var key = $"v4:{ipv4Only}_v6:{ipv6Only}";
        return HttpClientCache.GetOrAdd(key, _ =>
        {
            var handler = CreateHandler(ipv4Only, ipv6Only);
            return new HttpClient(handler, disposeHandler: true) { Timeout = DefaultTimeout };
        });
    }

    // ==================================================================
    //  SOCKS5
    // ==================================================================
    private static async Task<Stream> Socks5ConnectTrackerAsync(
        Socks5Options proxy, string destHost, int destPort,
        bool ipv4Only, bool ipv6Only, CancellationToken ct)
    {
        // Resolve tracker destinations locally through DoH and validate every
        // candidate before asking the proxy to connect to a numeric address.
        // This prevents remote SOCKS DNS from bypassing the SSRF address policy.
        var addresses = await CachedLookupAsync(destHost, ct);
        var candidates = addresses.Where(ip =>
            !IsUnsafeDestinationAddress(ip) &&
            (ipv4Only ? ip.AddressFamily == AddressFamily.InterNetwork :
             ipv6Only ? ip.AddressFamily == AddressFamily.InterNetworkV6 :
             true)).ToArray();

        if (candidates.Length == 0)
            throw new InvalidOperationException($"no suitable public IP address for proxied tracker {destHost}");

        Exception? lastError = null;
        foreach (var address in candidates)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                return await Socks5ConnectAsync(proxy, address.ToString(), destPort, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) { lastError = ex; }
        }

        throw new IOException($"Unable to connect through SOCKS5 to {destHost}:{destPort}.", lastError);
    }

    private static async Task<Stream> Socks5ConnectAsync(
        Socks5Options proxy, string destHost, int destPort, CancellationToken ct)
    {
        LogSocks($"连接 {proxy.Host}:{proxy.Port} → {destHost}:{destPort}");

        IPAddress[] proxyAddresses;
        if (IPAddress.TryParse(proxy.Host.Trim('[', ']'), out var literal))
            proxyAddresses = new[] { literal };
        else
        {
            try { proxyAddresses = await CachedLookupAsync(proxy.Host, ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                throw new IOException($"cannot resolve SOCKS5 proxy {proxy.Host}: {ex.Message}", ex);
            }
        }

        Exception? lastError = null;
        foreach (var proxyIp in proxyAddresses)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                return await Socks5ConnectAddressAsync(proxy, destHost, destPort, proxyIp, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) { lastError = ex; }
        }

        throw new IOException($"Unable to connect through SOCKS5 proxy {proxy.Host}:{proxy.Port}.", lastError);
    }

    private static async Task<Stream> Socks5ConnectAddressAsync(
        Socks5Options proxy, string destHost, int destPort, IPAddress proxyIp, CancellationToken ct)
    {
        var socket = new Socket(proxyIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(new IPEndPoint(proxyIp, proxy.Port), ct);
            var stream = new NetworkStream(socket, ownsSocket: true);

            byte[] hello = string.IsNullOrEmpty(proxy.Username)
                ? new byte[] { 0x05, 0x01, 0x00 }
                : new byte[] { 0x05, 0x02, 0x00, 0x02 };
            await stream.WriteAsync(hello, ct);
            var reply = new byte[2];
            await stream.ReadExactlyAsync(reply, ct);
            if (reply[0] != 0x05) throw new IOException("invalid SOCKS version");

            if (reply[1] == 0x02)
            {
                if (string.IsNullOrEmpty(proxy.Username))
                    throw new IOException("SOCKS requires auth but no credentials");
                var user = Encoding.UTF8.GetBytes(proxy.Username);
                var pass = Encoding.UTF8.GetBytes(proxy.Password ?? "");
                if (user.Length is 0 or > 255 || pass.Length is 0 or > 255)
                    throw new IOException("SOCKS username and password must each contain 1..255 UTF-8 bytes.");
                var auth = new byte[3 + user.Length + pass.Length];
                auth[0] = 0x01;
                auth[1] = (byte)user.Length;
                user.CopyTo(auth.AsSpan(2));
                auth[2 + user.Length] = (byte)pass.Length;
                pass.CopyTo(auth.AsSpan(3 + user.Length));
                await stream.WriteAsync(auth, ct);
                var authReply = new byte[2];
                await stream.ReadExactlyAsync(authReply, ct);
                if (authReply[0] != 0x01 || authReply[1] != 0x00)
                    throw new IOException("SOCKS auth failed");
            }
            else if (reply[1] != 0x00) throw new IOException($"SOCKS auth method not supported: {reply[1]}");

            byte[] addressBytes;
            byte addressType;
            if (IPAddress.TryParse(destHost.Trim('[', ']'), out var destinationIp))
            {
                addressBytes = destinationIp.GetAddressBytes();
                addressType = destinationIp.AddressFamily == AddressFamily.InterNetwork ? (byte)0x01 : (byte)0x04;
            }
            else
            {
                var asciiHost = new IdnMapping().GetAscii(destHost.Trim('[', ']').TrimEnd('.'));
                addressBytes = Encoding.ASCII.GetBytes(asciiHost);
                if (addressBytes.Length is 0 or > 255)
                    throw new IOException("SOCKS destination hostname must contain 1..255 ASCII bytes.");
                addressType = 0x03;
            }

            var addressPrefix = addressType == 0x03 ? 1 : 0;
            var req = new byte[4 + addressPrefix + addressBytes.Length + 2];
            req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = addressType;
            var offset = 4;
            if (addressType == 0x03) req[offset++] = (byte)addressBytes.Length;
            addressBytes.CopyTo(req.AsSpan(offset));
            BinaryPrimitives.WriteUInt16BigEndian(req.AsSpan(offset + addressBytes.Length), (ushort)destPort);
            await stream.WriteAsync(req, ct);

            var resp = new byte[4];
            await stream.ReadExactlyAsync(resp, ct);
            if (resp[0] != 0x05 || resp[1] != 0x00 || resp[2] != 0x00)
                throw new IOException($"SOCKS connect failed: {resp[1]}");

            int addrLen = resp[3] switch
            {
                0x01 => 4,
                0x04 => 16,
                0x03 => await ReadByteAsync(stream, ct),
                _ => 0,
            };
            if (addrLen == 0) throw new IOException("invalid SOCKS atyp");
            var bind = new byte[addrLen + 2];
            await stream.ReadExactlyAsync(bind, ct);

            LogSocks($"✓ {destHost}:{destPort} 已建立");
            return stream;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static async Task<int> ReadByteAsync(Stream stream, CancellationToken ct)
    {
        var b = new byte[1];
        await stream.ReadExactlyAsync(b, ct);
        return b[0];
    }

    // ==================================================================
    //  SAM (I2P)
    // ==================================================================
    private static async Task<Stream> GetSamConnectionAsync(string host, int port, CancellationToken ct)
    {
        // Each SAM stream gets its own session and socket. Reusing one raw stream for
        // concurrent HTTP connections can interleave independent tracker traffic.
        if (!Uri.TryCreate($"tcp://{SamHost}", UriKind.Absolute, out var samUri) ||
            string.IsNullOrWhiteSpace(samUri.Host) ||
            !string.IsNullOrEmpty(samUri.UserInfo) ||
            !string.IsNullOrEmpty(samUri.Query) ||
            !string.IsNullOrEmpty(samUri.Fragment) ||
            samUri.AbsolutePath != "/")
            throw new IOException($"Invalid SAM endpoint: {SamHost}");
        var samPort = samUri.IsDefaultPort ? 7656 : samUri.Port;
        if (samPort is < 1 or > 65535)
            throw new IOException($"Invalid SAM port in endpoint: {SamHost}");

        IPAddress[] addresses;
        if (IPAddress.TryParse(samUri.Host.Trim('[', ']'), out var literal))
            addresses = new[] { literal };
        else
            addresses = await CachedLookupAsync(samUri.Host, ct);

        if (addresses.Length == 0)
            throw new IOException($"Unable to resolve SAM endpoint {samUri.Host} through DoH.");

        Exception? lastError = null;
        foreach (var address in addresses)
        {
            var client = new TcpClient(address.AddressFamily) { NoDelay = true };
            try
            {
                await client.ConnectAsync(address, samPort, ct);
                var raw = client.GetStream();
                var reader = new BufferedStream(raw);

                await SamHelloAsync(reader, raw, ct);
                var sessionId = $"tracker-{RandomInt(0, 1 << 30)}";
                await SamCreateSessionAsync(reader, raw, sessionId, ct);
                await SamStreamConnectAsync(reader, raw, sessionId, host, port, ct);

                LogSam($"✓ {host}:{port} 已建立 via {samUri.Host}:{samPort}");
                return reader;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                client.Dispose();
                throw;
            }
            catch (Exception ex)
            {
                lastError = ex;
                client.Dispose();
            }
        }

        throw new IOException($"Unable to connect to SAM endpoint {SamHost}.", lastError);
    }

    private static async Task<string> ReadSamLineAsync(BufferedStream reader, CancellationToken ct)
    {
        var sb = new StringBuilder();
        var buf = new byte[1];
        while (true)
        {
            await reader.ReadExactlyAsync(buf, ct);
            if (buf[0] == (byte)'\n') break;
            if (buf[0] != (byte)'\r')
            {
                if (sb.Length >= 8192)
                    throw new IOException("SAM response line exceeded 8192 bytes.");
                sb.Append((char)buf[0]);
            }
        }
        return sb.ToString();
    }

    private static async Task SamHelloAsync(BufferedStream reader, Stream raw, CancellationToken ct)
    {
        await raw.WriteAsync(Encoding.ASCII.GetBytes("HELLO VERSION MIN=3.0 MAX=3.0\n"), ct);
        await raw.FlushAsync(ct);
        var line = await ReadSamLineAsync(reader, ct);
        if (!line.StartsWith("HELLO REPLY", StringComparison.Ordinal) ||
            !line.Contains("RESULT=OK", StringComparison.Ordinal))
            throw new IOException($"bad SAM hello reply: {line}");
    }

    private static async Task SamCreateSessionAsync(
        BufferedStream reader, Stream raw, string sessionId, CancellationToken ct)
    {
        var cmd = $"SESSION CREATE STYLE=STREAM ID={sessionId} DESTINATION=TRANSIENT\n";
        await raw.WriteAsync(Encoding.ASCII.GetBytes(cmd), ct);
        await raw.FlushAsync(ct);
        var line = await ReadSamLineAsync(reader, ct);
        if (!line.Contains("RESULT=OK", StringComparison.Ordinal))
            throw new IOException($"SAM session create failed: {line}");
    }

    private static async Task SamStreamConnectAsync(
        BufferedStream reader, Stream raw, string sessionId, string dest, int port, CancellationToken ct)
    {
        var cmd = $"STREAM CONNECT ID={sessionId} DESTINATION={dest} PORT={port}\n";
        await raw.WriteAsync(Encoding.ASCII.GetBytes(cmd), ct);
        await raw.FlushAsync(ct);
        var line = await ReadSamLineAsync(reader, ct);
        if (!line.Contains("RESULT=OK", StringComparison.Ordinal))
            throw new IOException($"SAM stream connect failed: {line}");
    }

    // ==================================================================
    //  HTTP 检查
    // ==================================================================
    private static async Task<(bool Alive, long? Ping, bool HasIpv6Peers, string? Error)> CheckHttpAttemptAsync(
        string trackerUrl, string infoHash, bool compact, bool ipv4Only, bool ipv6Only,
        CancellationToken ct)
    {
        if (!Uri.TryCreate(trackerUrl, UriKind.Absolute, out var baseUri))
            return (false, null, false, "invalid url");

        var builder = new UriBuilder(baseUri);

        var query = HttpUtility.ParseQueryString(baseUri.Query);
        query.Remove("info_hash");
        query["peer_id"] = PeerIdPrefix;
        query["port"] = "6881";
        query["uploaded"] = "0";
        query["downloaded"] = "0";
        query["left"] = "1";
        query["compact"] = compact ? "1" : "0";
        query["numwant"] = "0";
        query["event"] = "started";
        builder.Query = query.ToString();

        // info_hash is an arbitrary 20-byte value, not UTF-8 text. Percent-encode
        // each raw byte directly so high-bit bytes are not expanded or corrupted.
        var rawInfoHash = InfoHashBytes(infoHash);
        if (rawInfoHash is null)
            return (false, null, false, "invalid 20-byte info hash");
        var encodedInfoHash = string.Concat(rawInfoHash.Select(value =>
            "%" + value.ToString("X2", CultureInfo.InvariantCulture)));
        var existingQuery = builder.Query.TrimStart('?');
        builder.Query = string.IsNullOrEmpty(existingQuery)
            ? $"info_hash={encodedInfoHash}"
            : $"{existingQuery}&info_hash={encodedInfoHash}";

        var family = ipv4Only ? "v4" : ipv6Only ? "v6" : "any";
        LogHttp($"{family} GET {builder.Uri}");

        using var req = new HttpRequestMessage(HttpMethod.Get, builder.Uri);
        req.Headers.UserAgent.ParseAdd(RandomUa());

        var client = GetHttpClient(ipv4Only, ipv6Only);
        var sw = Stopwatch.StartNew();
        HttpResponseMessage resp;
        try
        {
            resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogHttp($"✗ {family} {trackerUrl}: {ex.Message}");
            return (false, null, false, ex.Message);
        }

        using (resp)
        {
            sw.Stop();
            var ping = sw.ElapsedMilliseconds;

            if (resp.StatusCode == HttpStatusCode.TooManyRequests)
            {
                LogHttp($"429 {trackerUrl}");
                if (resp.Headers.RetryAfter?.Delta is { } delta && delta > TimeSpan.Zero)
                {
                    try { await Task.Delay(delta, ct); }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                }
                return (false, ping, false, "rate limited");
            }

            if (resp.StatusCode != HttpStatusCode.OK)
            {
                LogHttp($"✗ {family} {trackerUrl}: HTTP {(int)resp.StatusCode} {resp.StatusCode}");
                return (false, ping, false, $"HTTP {(int)resp.StatusCode}");
            }

            byte[] body;
            try
            {
                await using var stream = await resp.Content.ReadAsStreamAsync(ct);
                using var ms = new MemoryStream();
                var buf = new byte[81920];
                int total = 0, n;
                while ((n = await stream.ReadAsync(buf, ct)) > 0)
                {
                    total += n;
                    if (total > 100 * 1024) break;
                    ms.Write(buf, 0, n);
                }
                body = ms.ToArray();
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                LogHttp($"✗ {family} {trackerUrl} read: {ex.Message}");
                return (false, ping, false, ex.Message);
            }

            if (IsHtml(body) || IsParkedDomain(body))
            {
                LogHttp($"✗ {family} {trackerUrl}: html/parked");
                return (false, ping, false, "html or parked");
            }

            if (BdecodeSimple(body))
            {
                var has6 = ResponseHasIpv6Peers(body);
                LogHttp($"✓ {family} {trackerUrl} {ping}ms{(has6 ? " +v6peers" : "")}");
                return (true, ping, has6, null);
            }

            if (resp.StatusCode == HttpStatusCode.OK && body.Length > 50000)
            {
                LogHttp($"✗ {family} {trackerUrl}: body too large ({body.Length})");
                return (false, ping, false, "too large");
            }

            LogHttp($"✗ {family} {trackerUrl}: invalid response (status={resp.StatusCode}, len={body.Length})");
            return (false, ping, false, "invalid response");
        }
    }

    private static async Task<(bool Alive, long? Ping, bool HasIpv6Peers, string? Error)> CheckHttpWithFamilyAsync(
        string trackerUrl, string infoHash, bool compact, bool ipv4Only, bool ipv6Only, CancellationToken ct)
    {
        if (RateLimiter is not null)
        {
            using var lease = await RateLimiter.AcquireAsync(1, ct);
            if (!lease.IsAcquired) return (false, null, false, "rate limited");
        }

        // A tracker URL's explicit port is authoritative. Never probe unrelated
        // fallback ports and report a different endpoint as the configured tracker.
        return await CheckHttpAttemptAsync(trackerUrl, infoHash, compact, ipv4Only, ipv6Only, ct);
    }

    public static async Task<(string Status, long? Ping, bool? V4, bool? V6)> CheckHttpAsync(
        string trackerUrl, string infoHash, bool useCompact0, CancellationToken ct)
    {
        var compact = !useCompact0;
        var (alive4, ping4, _, _) = await CheckHttpWithFamilyAsync(
            trackerUrl, infoHash, compact, true, false, ct);
        var (alive6, ping6, _, _) = await CheckHttpWithFamilyAsync(
            trackerUrl, infoHash, compact, false, true, ct);

        // Endpoint address-family reachability is measured by an actual
        // connection over that family, never inferred from peers in an announce
        // response (which describe peer availability, not tracker reachability).
        var has4 = alive4;
        var has6 = alive6;
        long? bestPing = has4 ? ping4 : null;
        if (has6 && (bestPing is null || ping6 < bestPing)) bestPing = ping6;

        return (has4, has6) switch
        {
            (true, true) => (StatusAlive, bestPing, true, true),
            (true, false) => (StatusAlive, bestPing, true, null),
            (false, true) => (StatusAlive, bestPing, null, true),
            _ => (StatusDead, null, null, null),
        };
    }

    // ==================================================================
    //  HTTP 响应辅助
    // ==================================================================
    private static bool IsHtml(ReadOnlySpan<byte> data)
    {
        var limit = Math.Min(data.Length, 200);
        var head = Encoding.UTF8.GetString(data[..limit]).ToLowerInvariant();
        return head.Contains("<html") || head.Contains("<!doctype") ||
               head.Contains("<body") || head.Contains("<head");
    }

    private static bool IsParkedDomain(ReadOnlySpan<byte> content)
    {
        var lower = Encoding.UTF8.GetString(content).ToLowerInvariant();
        string[] indicators =
        {
            "domain for sale", "domain is for sale", "buy this domain",
            "domain expired", "domain has expired", "this domain is expired",
            "register this domain", "domain available", "parked domain",
            "domain parking", "coming soon", "under construction",
            "page not found", "404 not found", "namecheap",
            "godaddy parked", "sedo domain parking", "domain portfolio",
            "premium domain", "afternic", "escrow.com", "dan.com/buy-domain",
            "undeveloped", "this webpage was generated by the domain owner",
            "hugedomains.com", "bodis.com", "sedoparking",
        };
        return indicators.Any(ind => lower.Contains(ind));
    }

    internal static bool BdecodeSimple(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2 || data[0] != (byte)'d') return false;

        var pos = 1;
        var hasInterval = false;
        var hasFailureReason = false;

        while (pos < data.Length && data[pos] != (byte)'e')
        {
            if (!TryReadBencodeString(data, ref pos, out var key) || pos >= data.Length)
                return false;

            if (key.SequenceEqual("failure reason"u8))
            {
                hasFailureReason = true;
                if (!SkipBencodeValue(data, ref pos, 0)) return false;
                continue;
            }

            if (key.SequenceEqual("interval"u8))
            {
                if (!TryReadBencodeInteger(data, ref pos, out var interval) || interval <= 0)
                    return false;
                hasInterval = true;
                continue;
            }

            if (key.SequenceEqual("peers"u8))
            {
                if (char.IsAsciiDigit((char)data[pos]))
                {
                    if (!TryReadBencodeString(data, ref pos, out var peers) || peers.Length % 6 != 0)
                        return false;
                }
                else if (data[pos] == (byte)'l')
                {
                    if (!SkipBencodeValue(data, ref pos, 0)) return false;
                }
                else return false;
                continue;
            }

            if (key.SequenceEqual("peers6"u8))
            {
                if (!char.IsAsciiDigit((char)data[pos]) ||
                    !TryReadBencodeString(data, ref pos, out var peers6) || peers6.Length % 18 != 0)
                    return false;
                continue;
            }

            if (!SkipBencodeValue(data, ref pos, 0))
                return false;
        }

        // A failure reason is an explicit tracker rejection, never an ALIVE response.
        // Trackers may omit peers when numwant=0 or when no peers are available.
        // Any peer payload that is present is still validated above.
        return !hasFailureReason && hasInterval &&
               pos == data.Length - 1 && data[pos] == (byte)'e';
    }

    private static bool TryReadBencodeInteger(ReadOnlySpan<byte> data, ref int pos, out long value)
    {
        value = 0;
        if (pos >= data.Length || data[pos] != (byte)'i') return false;
        var end = data[(pos + 1)..].IndexOf((byte)'e');
        if (end < 0) return false;
        var number = data.Slice(pos + 1, end);
        if (number.Length == 0 || number[0] == (byte)'+' ||
            !long.TryParse(Encoding.ASCII.GetString(number), NumberStyles.AllowLeadingSign,
                CultureInfo.InvariantCulture, out value))
            return false;
        pos += end + 2;
        return true;
    }

    private static bool TryReadBencodeString(ReadOnlySpan<byte> data, ref int pos, out ReadOnlySpan<byte> value)
    {
        value = default;
        var start = pos;
        while (pos < data.Length && data[pos] is >= (byte)'0' and <= (byte)'9')
            pos++;

        if (pos == start || pos >= data.Length || data[pos] != (byte)':')
            return false;
        if (!int.TryParse(Encoding.ASCII.GetString(data[start..pos]), out var length) || length < 0)
            return false;

        pos++;
        if (length > data.Length - pos)
            return false;
        value = data.Slice(pos, length);
        pos += length;
        return true;
    }

    private static bool SkipBencodeValue(ReadOnlySpan<byte> data, ref int pos, int depth)
    {
        if (pos >= data.Length || depth > 64) return false;

        switch (data[pos])
        {
            case (byte)'i':
            {
                var end = data[(pos + 1)..].IndexOf((byte)'e');
                if (end < 0) return false;
                var number = data.Slice(pos + 1, end);
                if (number.Length == 0 || !long.TryParse(Encoding.ASCII.GetString(number), out _))
                    return false;
                pos += end + 2;
                return true;
            }
            case (byte)'l':
            {
                pos++;
                while (pos < data.Length && data[pos] != (byte)'e')
                    if (!SkipBencodeValue(data, ref pos, depth + 1)) return false;
                if (pos >= data.Length) return false;
                pos++;
                return true;
            }
            case (byte)'d':
            {
                pos++;
                while (pos < data.Length && data[pos] != (byte)'e')
                {
                    if (!TryReadBencodeString(data, ref pos, out _)) return false;
                    if (!SkipBencodeValue(data, ref pos, depth + 1)) return false;
                }
                if (pos >= data.Length) return false;
                pos++;
                return true;
            }
            default:
                return TryReadBencodeString(data, ref pos, out _);
        }
    }

    private static bool ResponseHasIpv6Peers(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2 || data[0] != (byte)'d') return false;
        var pos = 1;
        while (pos < data.Length && data[pos] != (byte)'e')
        {
            if (!TryReadBencodeString(data, ref pos, out var key)) return false;
            if (key.SequenceEqual("peers6"u8))
            {
                if (!TryReadBencodeString(data, ref pos, out var peers6)) return false;
                return peers6.Length > 0 && peers6.Length % 18 == 0;
            }
            if (!SkipBencodeValue(data, ref pos, 0)) return false;
        }
        return false;
    }

    // ==================================================================
    //  UDP 检查
    // ==================================================================
    private static async Task<(bool Alive, long? Ping, bool HasIpv6Peers, string? Error)> CheckUdpAttemptAsync(
        string trackerUrl, string infoHash, bool ipv6Only, string targetPort, CancellationToken ct)
    {
        var u = new Uri(trackerUrl);
        var host = u.Host;
        var port = !string.IsNullOrEmpty(targetPort) ? targetPort :
            u.IsDefaultPort ? "6969" : u.Port.ToString();

        IPAddress[] ips;
        try
        {
            if (IPAddress.TryParse(host.Trim('[', ']'), out var literal))
                ips = new[] { literal };
            else
                ips = await CachedLookupAsync(host, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            LogUdp($"✗ {trackerUrl} DNS: {ex.Message}");
            return (false, null, false, ex.Message);
        }

        var candidates = ips.Where(ip =>
            !IsUnsafeDestinationAddress(ip) &&
            (ipv6Only
                ? ip.AddressFamily == AddressFamily.InterNetworkV6
                : ip.AddressFamily == AddressFamily.InterNetwork)).ToArray();
        if (candidates.Length == 0)
        {
            LogUdp($"✗ {trackerUrl} 无合适 IP（{string.Join(",", ips.Select(i => i.ToString()))}）");
            return (false, null, false, "no suitable IP");
        }

        (bool Alive, long? Ping, bool HasIpv6Peers, string? Error) last =
            (false, null, false, "all resolved addresses failed");
        foreach (var address in candidates)
        {
            ct.ThrowIfCancellationRequested();
            last = await CheckUdpAddressAsync(trackerUrl, infoHash, address, port, ipv6Only, ct);
            if (last.Alive) return last;
        }
        return last;
    }

    private static async Task<(bool Alive, long? Ping, bool HasIpv6Peers, string? Error)> CheckUdpAddressAsync(
        string trackerUrl, string infoHash, IPAddress addr, string port, bool ipv6Only, CancellationToken ct)
    {
        using var udp = new UdpClient(addr.AddressFamily);
        try { udp.Connect(addr, int.Parse(port)); }
        catch (Exception ex)
        {
            LogUdp($"✗ {trackerUrl} connect: {ex.Message}");
            return (false, null, false, ex.Message);
        }

        LogUdp($"{(ipv6Only ? "v6" : "v4")} {trackerUrl} -> {addr}:{port}");
        var start = Stopwatch.StartNew();

        const ulong protocolId = 0x41727101980;
        var transConnect = (uint)Random.Shared.NextInt64(0, uint.MaxValue);
        var connReq = new byte[16];
        BinaryPrimitives.WriteUInt64BigEndian(connReq, protocolId);
        BinaryPrimitives.WriteUInt32BigEndian(connReq.AsSpan(8), 0);
        BinaryPrimitives.WriteUInt32BigEndian(connReq.AsSpan(12), transConnect);

        try { await udp.SendAsync(connReq, ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogUdp($"✗ {trackerUrl} send connect: {ex.Message}");
            return (false, null, false, ex.Message);
        }

        UdpReceiveResult connResp;
        try
        {
            using var recvCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            recvCts.CancelAfter(DefaultTimeout);
            connResp = await udp.ReceiveAsync(recvCts.Token);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogUdp($"✗ {trackerUrl} connect timeout: {ex.Message}");
            return (false, null, false, ex.Message);
        }

        if (connResp.Buffer.Length < 16)
        {
            LogUdp($"✗ {trackerUrl} connect response too short");
            return (false, null, false, "connect response too short");
        }
        var connSpan = connResp.Buffer.AsSpan();
        var action = BinaryPrimitives.ReadUInt32BigEndian(connSpan);
        var trans = BinaryPrimitives.ReadUInt32BigEndian(connSpan[4..]);
        if (action != 0 || trans != transConnect)
        {
            LogUdp($"✗ {trackerUrl} connect action mismatch");
            return (false, null, false, "connect transaction mismatch");
        }
        var connectionId = BinaryPrimitives.ReadUInt64BigEndian(connSpan[8..]);

        var ih = InfoHashBytes(infoHash);
        if (ih is null)
            return (false, null, false, "invalid 20-byte info hash");
        var transAnnounce = (uint)Random.Shared.NextInt64(0, uint.MaxValue);
        var annReq = new byte[98];
        BinaryPrimitives.WriteUInt64BigEndian(annReq, connectionId);
        BinaryPrimitives.WriteUInt32BigEndian(annReq.AsSpan(8), 1);
        BinaryPrimitives.WriteUInt32BigEndian(annReq.AsSpan(12), transAnnounce);
        ih.CopyTo(annReq, 16);
        Encoding.ASCII.GetBytes(PeerIdPrefix).CopyTo(annReq, 36);
        BinaryPrimitives.WriteUInt64BigEndian(annReq.AsSpan(64), 1); // left: keep the test peer incomplete
        BinaryPrimitives.WriteUInt32BigEndian(annReq.AsSpan(80), 2);
        BinaryPrimitives.WriteUInt32BigEndian(annReq.AsSpan(84), 0);
        BinaryPrimitives.WriteUInt32BigEndian(annReq.AsSpan(88), 0);
        BinaryPrimitives.WriteUInt32BigEndian(annReq.AsSpan(92), 0);
        BinaryPrimitives.WriteUInt16BigEndian(annReq.AsSpan(96), 6881);

        try { await udp.SendAsync(annReq, ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogUdp($"✗ {trackerUrl} send announce: {ex.Message}");
            return (false, null, false, ex.Message);
        }

        UdpReceiveResult annResp;
        try
        {
            using var recvCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            recvCts.CancelAfter(DefaultTimeout);
            annResp = await udp.ReceiveAsync(recvCts.Token);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogUdp($"✗ {trackerUrl} announce timeout: {ex.Message}");
            return (false, null, false, ex.Message);
        }

        start.Stop();
        var ping = start.ElapsedMilliseconds;

        var respSpan = annResp.Buffer.AsSpan();
        if (!TryValidateUdpAnnounceResponse(respSpan, transAnnounce, out var validationError))
        {
            LogUdp($"✗ {trackerUrl} invalid announce response: {validationError}");
            return (false, ping, false, validationError);
        }

        const bool has6 = false; // UDP announce responses carry IPv4 compact peers only.

        LogUdp($"✓ {trackerUrl} {ping}ms{(has6 ? " +v6peers" : "")}");
        return (true, ping, has6, null);
    }

    internal static bool TryValidateUdpAnnounceResponse(
        ReadOnlySpan<byte> response, uint expectedTransaction, out string? error)
    {
        error = null;
        if (response.Length < 8)
        {
            error = "announce response too short";
            return false;
        }

        var action = BinaryPrimitives.ReadUInt32BigEndian(response);
        var transaction = BinaryPrimitives.ReadUInt32BigEndian(response[4..]);
        if (transaction != expectedTransaction)
        {
            error = "announce transaction mismatch";
            return false;
        }

        if (action == 3)
        {
            error = $"tracker error: {Encoding.UTF8.GetString(response[8..])}";
            return false;
        }
        if (action != 1)
        {
            error = $"invalid announce action: {action}";
            return false;
        }
        if (response.Length < 20)
        {
            error = "announce response too short";
            return false;
        }
        if (BinaryPrimitives.ReadUInt32BigEndian(response[8..]) == 0)
        {
            error = "announce interval must be positive";
            return false;
        }
        if ((response.Length - 20) % 6 != 0)
        {
            error = "malformed compact IPv4 peer payload";
            return false;
        }
        return true;
    }

    private static async Task<(bool Alive, long? Ping, bool HasIpv6Peers, string? Error)> CheckUdpWithFamilyAsync(
        string trackerUrl, string infoHash, bool ipv6Only, CancellationToken ct)
    {
        if (RateLimiter is not null)
        {
            using var lease = await RateLimiter.AcquireAsync(1, ct);
            if (!lease.IsAcquired) return (false, null, false, "rate limited");
        }

        var u = new Uri(trackerUrl);
        // UDP tracker ports are part of the tracker URL and must not be guessed.
        var port = u.IsDefaultPort ? "6969" : u.Port.ToString();
        return await CheckUdpAttemptAsync(trackerUrl, infoHash, ipv6Only, port, ct);
    }

    public static async Task<(string Status, long? Ping, bool? V4, bool? V6)> CheckUdpAsync(
        string trackerUrl, string infoHash, CancellationToken ct)
    {
        var (alive4, ping4, has6InResp4, _) = await CheckUdpWithFamilyAsync(trackerUrl, infoHash, false, ct);
        var has4 = alive4;
        long? bestPing = has4 ? ping4 : null;
        var has6 = has4 && has6InResp4;

        if (!has6)
        {
            var (alive6, ping6, _, _) = await CheckUdpWithFamilyAsync(trackerUrl, infoHash, true, ct);
            if (alive6)
            {
                has6 = true;
                if (bestPing is null || ping6 < bestPing) bestPing = ping6;
            }
        }

        return (has4, has6) switch
        {
            (true, true) => (StatusAlive, bestPing, true, true),
            (true, false) => (StatusAlive, bestPing, true, null),
            (false, true) => (StatusAlive, bestPing, null, true),
            _ => (StatusDead, null, null, null),
        };
    }

    // ==================================================================
    //  WSS 检查
    // ==================================================================
    private static async Task<(bool Alive, long? Ping, string? Error)> CheckWssWithFamilyAsync(
        string trackerUrl, string infoHash, bool ipv4Only, bool ipv6Only, CancellationToken ct)
    {
        if (RateLimiter is not null)
        {
            using var lease = await RateLimiter.AcquireAsync(1, ct);
            if (!lease.IsAcquired) return (false, null, "rate limited");
        }

        var family = ipv4Only ? "v4" : ipv6Only ? "v6" : "any";
        var uri = new Uri(trackerUrl);

        // Always route WebSocket handshakes through the custom handler. The default
        // ClientWebSocket path would bypass the mandatory DoH resolver and use OS DNS.
        using var invoker = new HttpMessageInvoker(
            CreateHandler(ipv4Only, ipv6Only), disposeHandler: true);
        using var ws = new ClientWebSocket();
        ws.Options.SetRequestHeader("User-Agent", "WebTorrent/1.0");
        // TLS validation belongs to CreateHandler's SslOptions because ConnectAsync
        // uses the custom HttpMessageInvoker. Setting it on ClientWebSocketOptions
        // at the same time causes a runtime configuration exception.

        LogWss($"{family} {trackerUrl}");
        var sw = Stopwatch.StartNew();
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(DefaultTimeout);
            await ws.ConnectAsync(uri, invoker, cts.Token);

            var announce = new
            {
                action = "announce",
                info_hash = infoHash,
                peer_id = PeerIdPrefix,
                port = 6881,
                uploaded = 0L,
                downloaded = 0L,
                left = 1L,
                numwant = 0,
                @event = "started",
            };
            var request = JsonSerializer.SerializeToUtf8Bytes(announce);
            await ws.SendAsync(new ArraySegment<byte>(request), WebSocketMessageType.Text, true, cts.Token);

            using var response = new MemoryStream();
            var buffer = new byte[8192];
            while (true)
            {
                var received = await ws.ReceiveAsync(new ArraySegment<byte>(buffer), cts.Token);
                if (received.MessageType == WebSocketMessageType.Close)
                    throw new IOException("tracker closed WebSocket before announce response");
                if (received.MessageType != WebSocketMessageType.Text)
                    throw new InvalidDataException("WebSocket tracker response must be a text JSON message");
                if (response.Length + received.Count > 64 * 1024)
                    throw new InvalidDataException("WebSocket tracker response exceeded 64 KiB");
                response.Write(buffer, 0, received.Count);
                if (received.EndOfMessage) break;
            }

            var responseBytes = response.ToArray();
            if (!TryValidateWebSocketAnnounceResponse(responseBytes, out var responseError))
                throw new InvalidDataException(responseError ?? "invalid WebSocket announce response");
            sw.Stop();
            LogWss($"✓ {family} {trackerUrl} announce {sw.ElapsedMilliseconds}ms");
            return (true, sw.ElapsedMilliseconds, null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogWss($"✗ {family} {trackerUrl}: {ex.Message}");
            return (false, null, ex.Message);
        }
    }

    internal static bool TryValidateWebSocketAnnounceResponse(byte[] payload, out string? error)
    {
        error = null;
        try
        {
            using var document = JsonDocument.Parse(payload);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                error = "WebSocket announce response must be a JSON object";
                return false;
            }

            if (root.TryGetProperty("action", out var action) &&
                action.ValueKind == JsonValueKind.String &&
                !string.Equals(action.GetString(), "announce", StringComparison.OrdinalIgnoreCase))
            {
                error = $"unexpected WebSocket tracker action: {action.GetString()}";
                return false;
            }

            if (root.TryGetProperty("failure reason", out var failure) ||
                root.TryGetProperty("failure_reason", out failure) ||
                root.TryGetProperty("error", out failure))
            {
                error = $"tracker error: {failure}";
                return false;
            }

            var hasInterval = root.TryGetProperty("interval", out var interval) &&
                              interval.ValueKind == JsonValueKind.Number &&
                              interval.TryGetInt32(out var seconds) && seconds > 0;
            var hasPeers = root.TryGetProperty("peers", out var peers) &&
                           peers.ValueKind is JsonValueKind.Array or JsonValueKind.String;
            var hasPeers6 = root.TryGetProperty("peers6", out var peers6) &&
                            peers6.ValueKind is JsonValueKind.Array or JsonValueKind.String;
            if (!hasInterval && !hasPeers && !hasPeers6)
            {
                error = "WebSocket JSON does not contain interval or peer data";
                return false;
            }
            return true;
        }
        catch (JsonException ex)
        {
            error = $"invalid WebSocket tracker JSON: {ex.Message}";
            return false;
        }
    }

    public static async Task<(string Status, long? Ping, bool? V4, bool? V6)> CheckWssAsync(
        string trackerUrl, string infoHash, CancellationToken ct)
    {
        var (alive4, ping4, _) = await CheckWssWithFamilyAsync(trackerUrl, infoHash, true, false, ct);
        var has4 = alive4;
        long? bestPing = has4 ? ping4 : null;

        var (alive6, ping6, _) = await CheckWssWithFamilyAsync(trackerUrl, infoHash, false, true, ct);
        var has6 = alive6;
        if (has6 && (bestPing is null || ping6 < bestPing)) bestPing = ping6;

        return (has4, has6) switch
        {
            (true, true) => (StatusAlive, bestPing, true, true),
            (true, false) => (StatusAlive, bestPing, true, null),
            (false, true) => (StatusAlive, bestPing, null, true),
            _ => (StatusDead, null, null, null),
        };
    }

    // ==================================================================
    //  统一入口
    // ==================================================================
    public static async Task<CheckResult> ValidateTrackerAsync(string trackerUrl, int maxAttempts, CancellationToken ct)
    {
        if (maxAttempts is < 1 or > 11)
            throw new ArgumentOutOfRangeException(nameof(maxAttempts), "范围必须为 1..11");

        CheckResult last = new(trackerUrl, StatusInvalid, null, null, null);
        for (int attempt = 0; attempt < maxAttempts; attempt++)
        {
            if (!Uri.TryCreate(trackerUrl, UriKind.Absolute, out var u))
            {
                LogResult(trackerUrl, StatusInvalid, null, null, null);
                return new CheckResult(trackerUrl, StatusInvalid, null, null, null);
            }

            var scheme = u.Scheme.ToLowerInvariant();
            var infoHash = NextInfoHash();
            string status;
            long? ping = null;
            bool? v4 = null, v6 = null;

            try
            {
                switch (scheme)
                {
                    case "http" or "https":
                        (status, ping, v4, v6) = await CheckHttpAsync(trackerUrl, infoHash, Compact0Fallback, ct);
                        break;
                    case "udp":
                        (status, ping, v4, v6) = await CheckUdpAsync(trackerUrl, infoHash, ct);
                        break;
                    case "ws" or "wss":
                        (status, ping, v4, v6) = await CheckWssAsync(trackerUrl, infoHash, ct);
                        break;
                    default:
                        status = StatusInvalid;
                        break;
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                LogErr($"{trackerUrl}: {ex.Message}");
                status = StatusDead;
            }

            last = new CheckResult(trackerUrl, status, ping, v4, v6);
            if (status != StatusDead)
            {
                LogResult(trackerUrl, status, ping, v4, v6);
                return last;
            }

            if (attempt < maxAttempts - 1)
            {
                LogWarn($"重试 {attempt + 1}/{maxAttempts - 1}: {trackerUrl}");
                try { await Task.Delay(500 + RandomInt(0, 1001), ct); }
                catch (OperationCanceledException)
                {
                    LogResult(trackerUrl, last.Status, last.PingMs, last.SupportsIPv4, last.SupportsIPv6);
                    return last;
                }
            }
        }

        LogResult(trackerUrl, last.Status, last.PingMs, last.SupportsIPv4, last.SupportsIPv6);
        return last;
    }

    // ==================================================================
    //  tracker 列表加载
    // ==================================================================
    public static async Task<List<string>> LoadAllTrackersFromInputAsync(string inputFile)
    {
        var text = await File.ReadAllTextAsync(inputFile);
        text = text.Replace(',', '\n');

        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        using var reader = new StringReader(text);
        int lineNo = 0;
        while (await reader.ReadLineAsync() is { } line)
        {
            lineNo++;
            var parsed = ParseTrackerLine(line);
            if (string.IsNullOrWhiteSpace(parsed) || parsed.StartsWith('#')) continue;

            foreach (Match m in TrackerRe.Matches(parsed))
            {
                var (norm, err) = NormalizeTrackerUrl(m.Value);
                if (norm is not null && seen.Add(norm))
                    result.Add(norm);
                else if (err is not null)
                    LogWarn($"line {lineNo}: {m.Value} → {err}");
            }
        }
        LogInput($"读取完成: {inputFile}（{result.Count} 个唯一 tracker，共 {lineNo} 行）");
        return result;
    }

    private static bool IsI2pHost(string host) =>
        host.TrimEnd('.').EndsWith(".i2p", StringComparison.OrdinalIgnoreCase);

    public static string GetProtocolFromUrl(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var u)) return "unknown";
        if (IsI2pHost(u.Host)) return "i2p";
        var scheme = u.Scheme.ToLowerInvariant();
        return scheme is "ws" or "wss" ? "ws" : scheme;
    }

    // ==================================================================
    //  并发调度
    // ==================================================================
    public static async Task PreResolveDnsAsync(List<string> trackers, CancellationToken ct)
    {
        if (trackers.Count == 0) return;
        LogDns($"预解析 {trackers.Count} 个 host");
        using var sem = new SemaphoreSlim(200, 200);
        var tasks = new List<Task>(trackers.Count);
        try
        {
            foreach (var rawUrl in trackers)
            {
                await sem.WaitAsync(ct);
                tasks.Add(ResolveOneAsync(rawUrl));
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Drain the tasks that were already scheduled below.
        }

        // Even when the global token is cancelled while queuing work, observe every
        // resolver task already started before returning.
        await Task.WhenAll(tasks);
        ct.ThrowIfCancellationRequested();
        LogDns($"预解析完成（{trackers.Count} 个 host）");

        async Task ResolveOneAsync(string rawUrl)
        {
            try
            {
                ct.ThrowIfCancellationRequested();
                if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var u)) return;
                var host = u.Host;
                if (string.IsNullOrEmpty(host) || host.EndsWith(".i2p", StringComparison.OrdinalIgnoreCase)) return;
                if (GetDns(host, out _)) return;
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromSeconds(30));
                try { await CachedLookupAsync(host, timeout.Token); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (OperationCanceledException) { LogWarn($"预解析 {host} 超时"); }
                catch (Exception ex) { LogWarn($"预解析 {host} 失败: {ex.Message}"); }
            }
            finally { sem.Release(); }
        }
    }

    public static async Task<List<CheckResult>> RunChecksAsync(
        List<string> trackers, int workers, int retries, CancellationToken ct)
    {
        if (trackers.Count == 0) return new List<CheckResult>();
        if (workers is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(workers));
        if (retries is < 0 or > 10) throw new ArgumentOutOfRangeException(nameof(retries));

        LogBoot($"启动检查池: {trackers.Count} tracker, {workers} worker");
        var resultChannel = Channel.CreateUnbounded<CheckResult>(
            new UnboundedChannelOptions { SingleReader = true });
        var taskChannel = Channel.CreateBounded<string>(new BoundedChannelOptions(Math.Max(1, workers * 2))
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleWriter = true,
            SingleReader = false,
        });

        var workerTasks = new Task[workers];
        for (int i = 0; i < workers; i++)
        {
            workerTasks[i] = Task.Run(async () =>
            {
                try
                {
                    await foreach (var url in taskChannel.Reader.ReadAllAsync(ct))
                    {
                        ct.ThrowIfCancellationRequested();
                        try
                        {
                            var result = await ValidateTrackerAsync(url, retries + 1, ct);
                            await resultChannel.Writer.WriteAsync(result, CancellationToken.None);
                        }
                        catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                        catch (Exception ex)
                        {
                            LogErr($"worker failed for {url}: {ex.Message}");
                            await resultChannel.Writer.WriteAsync(
                                new CheckResult(url, StatusDead, null, null, null), CancellationToken.None);
                        }
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
            }, CancellationToken.None);
        }

        var producerTask = Task.Run(async () =>
        {
            try
            {
                foreach (var url in trackers)
                    await taskChannel.Writer.WriteAsync(url, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
            finally { taskChannel.Writer.TryComplete(); }
        }, CancellationToken.None);

        try { await Task.WhenAll(workerTasks.Append(producerTask)); }
        finally
        {
            taskChannel.Writer.TryComplete();
            resultChannel.Writer.TryComplete();
        }

        var results = new List<CheckResult>();
        await foreach (var result in resultChannel.Reader.ReadAllAsync(CancellationToken.None))
            results.Add(result);
        return results;
    }

    // ==================================================================
    //  历史记录
    // ==================================================================
    private static async Task<Dictionary<string, TrackerHistory>> LoadHistoryAsync(string path)
    {
        var hist = new Dictionary<string, TrackerHistory>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(path)) return hist;

        foreach (var line in await File.ReadAllLinesAsync(path))
        {
            var parts = line.Split('\t');
            if (parts.Length < 7) continue;

            var h = new TrackerHistory();
            ulong.TryParse(parts[1], out h.Checks);
            ulong.TryParse(parts[2], out h.AliveChecks);
            long.TryParse(parts[3], out h.FirstSeenTs);
            long.TryParse(parts[4], out h.FirstAliveTs);
            long.TryParse(parts[5], out h.LastSeenTs);
            long.TryParse(parts[6], out h.LastAliveTs);
            if (parts.Length >= 8) long.TryParse(parts[7], out h.StreakAliveStartTs);
            else if (h.LastSeenTs != 0 && h.LastSeenTs == h.LastAliveTs) h.StreakAliveStartTs = h.LastSeenTs;

            hist[parts[0]] = h;
        }
        return hist;
    }

    private static async Task SaveHistoryAsync(string path, Dictionary<string, TrackerHistory> hist)
    {
        var tempPath = path + ".tmp";
        try
        {
            await using (var writer = new StreamWriter(tempPath, false, new UTF8Encoding(false)))
            {
                foreach (var kv in hist.OrderBy(kv => kv.Key, StringComparer.Ordinal))
                {
                    var h = kv.Value;
                    await writer.WriteLineAsync($"{kv.Key}\t{h.Checks}\t{h.AliveChecks}\t{h.FirstSeenTs}\t{h.FirstAliveTs}\t{h.LastSeenTs}\t{h.LastAliveTs}\t{h.StreakAliveStartTs}");
                }
                await writer.FlushAsync();
            }
            File.Move(tempPath, path, true);
        }
        finally { if (File.Exists(tempPath)) File.Delete(tempPath); }
    }

    private static void UpdateHistory(
        Dictionary<string, TrackerHistory> hist, Dictionary<string, TrackerEntry> results, long nowTs)
    {
        foreach (var (url, entry) in results)
        {
            if (!hist.TryGetValue(url, out var h))
            {
                h = new TrackerHistory();
                hist[url] = h;
            }

            var lastWasAlive = h.LastSeenTs != 0 && h.LastSeenTs == h.LastAliveTs;
            h.Checks++;
            if (h.FirstSeenTs == 0) h.FirstSeenTs = nowTs;
            h.LastSeenTs = nowTs;

            if (entry.Status == StatusAlive)
            {
                if (!lastWasAlive || h.StreakAliveStartTs == 0) h.StreakAliveStartTs = nowTs;
                h.AliveChecks++;
                if (h.FirstAliveTs == 0) h.FirstAliveTs = nowTs;
                h.LastAliveTs = nowTs;
            }
            else h.StreakAliveStartTs = 0;
        }
    }

    // ==================================================================
    //  合并输出
    // ==================================================================
    public static async Task MergeAndOutputAsync(
        List<string> allTrackers,
        List<CheckResult> httpResults,
        List<CheckResult> udpWssResults,
        string outputDir)
    {
        LogMerge($"合并 {httpResults.Count} HTTP 结果 + {udpWssResults.Count} UDP/WSS 结果 → {allTrackers.Count} tracker");

        var allEntries = new Dictionary<string, TrackerEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in httpResults.Concat(udpWssResults))
        {
            allEntries[r.Url] = new TrackerEntry(
                r.Url, r.Status, GetProtocolFromUrl(r.Url), r.PingMs, r.SupportsIPv4, r.SupportsIPv6);
        }

        var finalEntries = new List<TrackerEntry>(allTrackers.Count);
        var aliveList = new List<string>();
        var aliveHttp = new List<string>();
        var aliveHttps = new List<string>();
        var aliveUdp = new List<string>();
        var aliveWss = new List<string>();
        var aliveI2P = new List<string>();
        var aliveV4Only = new List<string>();
        var aliveV6Only = new List<string>();
        var aliveDual = new List<string>();

        int totalAlive = 0, totalDead = 0, totalInvalid = 0;
        long sumPing = 0, countPing = 0;
        long minPing = -1, maxPing = 0;

        foreach (var url in allTrackers)
        {
            if (!allEntries.TryGetValue(url, out var entry))
                entry = new TrackerEntry(url, StatusInvalid, GetProtocolFromUrl(url), null, null, null);

            finalEntries.Add(entry);

            switch (entry.Status)
            {
                case StatusAlive:
                    aliveList.Add(url);
                    totalAlive++;

                    switch (entry.Protocol)
                    {
                        case "http": aliveHttp.Add(url); break;
                        case "https": aliveHttps.Add(url); break;
                        case "udp": aliveUdp.Add(url); break;
                        case "ws" or "wss": aliveWss.Add(url); break;
                        case "i2p": aliveI2P.Add(url); break;
                    }

                    if (entry.SupportsIPv4 == true && entry.SupportsIPv6 == true) aliveDual.Add(url);
                    else if (entry.SupportsIPv4 == true) aliveV4Only.Add(url);
                    else if (entry.SupportsIPv6 == true) aliveV6Only.Add(url);

                    if (entry.PingMs is { } p)
                    {
                        sumPing += p;
                        countPing++;
                        if (minPing == -1) minPing = p;
                        else minPing = Math.Min(minPing, p);
                        maxPing = Math.Max(maxPing, p);
                    }
                    break;

                case StatusDead: totalDead++; break;
                default: totalInvalid++; break;
            }
        }

        aliveList.Sort(StringComparer.Ordinal);
        Directory.CreateDirectory(outputDir);

        var txtFiles = new Dictionary<string, List<string>>
        {
            ["tracker_all.txt"] = allTrackers.Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(x => x, StringComparer.Ordinal).ToList(),
            ["trackers_best.txt"] = aliveList,
            ["trackers_best_http.txt"] = SortUnique(aliveHttp),
            ["trackers_best_https.txt"] = SortUnique(aliveHttps),
            ["trackers_best_udp.txt"] = SortUnique(aliveUdp),
            ["trackers_best_ws.txt"] = SortUnique(aliveWss),
            ["trackers_best_i2p.txt"] = SortUnique(aliveI2P),
            ["trackers_alive_ipv4only.txt"] = SortUnique(aliveV4Only),
            ["trackers_alive_ipv6only.txt"] = SortUnique(aliveV6Only),
            ["trackers_alive_dualstack.txt"] = SortUnique(aliveDual),
        };

        foreach (var (name, lines) in txtFiles)
        {
            await WriteAllLinesAtomicAsync(Path.Combine(outputDir, name), lines);
            LogMerge($"写入 {name} ({lines.Count} 条)");
        }

        var protocols = new ProtocolStats();
        foreach (var u in aliveList)
        {
            switch (GetProtocolFromUrl(u))
            {
                case "http": protocols.Http++; break;
                case "https": protocols.Https++; break;
                case "udp": protocols.Udp++; break;
                case "ws" or "wss": protocols.Wss++; break;
                case "i2p": protocols.I2P++; break;
            }
        }

        var total = allTrackers.Count;
        if (total > 0)
        {
            protocols.HttpPct = protocols.Http * 100.0 / total;
            protocols.HttpsPct = protocols.Https * 100.0 / total;
            protocols.UdpPct = protocols.Udp * 100.0 / total;
            protocols.WssPct = protocols.Wss * 100.0 / total;
        }

        var historyPath = Path.Combine(outputDir, "tracker_history.tsv");
        var history = await LoadHistoryAsync(historyPath);
        var nowTs = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        UpdateHistory(history, allEntries, nowTs);
        await SaveHistoryAsync(historyPath, history);
        LogMerge($"历史记录已更新（{history.Count} 条）");

        var avgPing = countPing > 0 ? (double)sumPing / countPing : 0;
        if (minPing == -1) minPing = 0;

        var data = new FrontendData
        {
            Total = total,
            AliveCount = totalAlive,
            DeadCount = totalDead,
            InvalidCount = totalInvalid,
            UptimePct = total > 0 ? totalAlive * 100.0 / total : 0,
            Protocols = protocols,
            Trackers = finalEntries,
            AvgPingMs = avgPing,
            MinPingMs = minPing,
            MaxPingMs = maxPing,
        };

        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(data, JsonOpts);
        await WriteAllBytesAtomicAsync(Path.Combine(outputDir, "trackers.json"), jsonBytes);
        LogMerge($"写入 trackers.json ({jsonBytes.Length} 字节)");

        LogMerge($"{Green}ALIVE {totalAlive}{Reset} / {Red}DEAD {totalDead}{Reset} / {Yellow}INVALID {totalInvalid}{Reset} (total {total})");
        LogMerge($"协议分布: HTTP={protocols.Http} HTTPS={protocols.Https} UDP={protocols.Udp} WSS={protocols.Wss} I2P={protocols.I2P}");
        if (countPing > 0)
            LogMerge($"延迟: avg={avgPing:F1}ms min={minPing}ms max={maxPing}ms ({countPing} 个样本)");
        LogMerge($"✅ 合并完成，数据已写入 {outputDir}");
    }

    private static async Task WriteAllLinesAtomicAsync(string path, IEnumerable<string> lines)
    {
        var tempPath = path + ".tmp";
        try
        {
            await File.WriteAllLinesAsync(tempPath, lines, new UTF8Encoding(false));
            File.Move(tempPath, path, true);
        }
        finally
        {
            if (File.Exists(tempPath)) File.Delete(tempPath);
        }
    }

    private static async Task WriteAllBytesAtomicAsync(string path, byte[] bytes)
    {
        var tempPath = path + ".tmp";
        try
        {
            await File.WriteAllBytesAsync(tempPath, bytes);
            File.Move(tempPath, path, true);
        }
        finally
        {
            if (File.Exists(tempPath)) File.Delete(tempPath);
        }
    }

    private static List<string> SortUnique(List<string> items)
    {
        if (items.Count == 0) return items;
        items.Sort(StringComparer.Ordinal);
        var result = new List<string>(items.Count) { items[0] };
        for (int i = 1; i < items.Count; i++)
            if (!string.Equals(items[i], items[i - 1], StringComparison.Ordinal))
                result.Add(items[i]);
        return result;
    }
}