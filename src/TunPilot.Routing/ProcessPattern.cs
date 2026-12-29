using static TunPilot.Routing.RoutingConfiguration;

namespace TunPilot.Routing;

/// <summary>白名单与普通进程规则使用相同的文件名和 Windows 路径约定。</summary>
internal static class ProcessPattern
{
    public static string Normalize(string type, string value, string rulePath)
    {
        if (type is not ("PROCESS-NAME" or "PROCESS-PATH"))
            throw Invalid($"{rulePath}.type", "仅支持 PROCESS-NAME 或 PROCESS-PATH。");
        if (string.IsNullOrWhiteSpace(value) || value != value.Trim())
            throw Invalid($"{rulePath}.value", "匹配值不能为空或包含首尾空白。");

        if (type == "PROCESS-NAME")
            return IsFileName(value) ? value : throw Invalid($"{rulePath}.value", "需要进程文件名。");

        string path = value.Replace('/', '\\');
        return IsProcessPath(path) ? path : throw Invalid($"{rulePath}.value", "需要完整的 Windows 进程路径。");
    }

    private static bool IsFileName(string name) =>
        name.Length > 0 && !name.EndsWith('.') && !name.EndsWith(' ') &&
        !name.Any(char.IsControl) && name.IndexOfAny(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) < 0;

    private static bool IsProcessPath(string path)
    {
        bool unc = path.StartsWith(@"\\", StringComparison.Ordinal);
        if (!unc && !(path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1..3] == @":\"))
            return false;

        string[] parts = path[(unc ? 2 : 3)..].Split('\\');
        return (!unc || parts.Length >= 3) && parts.All(IsFileName);
    }
}
