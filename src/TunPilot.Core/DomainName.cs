using System.Globalization;
using System.Net;

namespace TunPilot.Core;

public static class DomainName
{
    private static readonly IdnMapping Idn = new() { UseStd3AsciiRules = true };

    /// <summary>统一国际化域名和末尾的根标签，不执行 DNS 查询。</summary>
    public static string Normalize(string domain)
    {
        string ascii = Idn.GetAscii(domain);
        if (ascii.EndsWith('.'))
            ascii = ascii[..^1];

        if (ascii.Length == 0 || IPAddress.TryParse(ascii, out _) || ascii.All(c => char.IsAsciiDigit(c) || c == '.'))
            throw new ArgumentException("域名不能是 IP 地址或纯数字地址。", nameof(domain));

        return ascii.ToLowerInvariant();
    }
}
