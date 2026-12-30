using System.Net;
using TunPilot.Core;

namespace TunPilot.Dns;

/// <summary>在启用接管前解析代理域名。查表时绝不临时发起可能再次进入隧道的 DNS 请求。</summary>
public sealed class ProxyAddressBook
{
    private readonly Dictionary<string, IReadOnlyList<IPAddress>> _entries = new(StringComparer.OrdinalIgnoreCase);

    private ProxyAddressBook() { }

    public static async Task<ProxyAddressBook> ResolveAsync(IEnumerable<Outbound.Socks5> proxies,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(proxies);
        var book = new ProxyAddressBook();
        foreach (var proxy in proxies)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (IPAddress.TryParse(proxy.Host, out _))
                continue;
            string host = DomainName.Normalize(proxy.Host);
            if (!book._entries.ContainsKey(host))
            {
                var addresses = await System.Net.Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
                if (addresses.Length == 0)
                    throw new IOException("代理域名没有可用地址。");
                book._entries.Add(host, Array.AsReadOnly(addresses));
            }
        }
        return book;
    }

    public IReadOnlyList<IPAddress> Lookup(string host) =>
        _entries.TryGetValue(host, out var addresses) ? addresses
            : throw new IOException("代理或中继域名尚未解析，请恢复网络后重新启动转发。");
}
