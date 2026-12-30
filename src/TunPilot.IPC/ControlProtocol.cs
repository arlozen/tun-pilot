using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TunPilot.IPC;

/// <summary>每个连接一次请求和响应。小端字节长度后跟 UTF-8 JSON。</summary>
public static class ControlProtocol
{
    public const string PipeName = "TunPilot.Control";
    public const int Version = 1;
    private const int RequestLimit = 1024;
    private const int ResponseLimit = 65536;
    private static readonly JsonSerializerOptions Options = new()
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true
    };

    public static Task<ControlRequest> ReadRequestAsync(Stream stream, CancellationToken token) =>
        ReadAsync<ControlRequest>(stream, RequestLimit, token);

    public static Task<ControlResponse> ReadResponseAsync(Stream stream, CancellationToken token) =>
        ReadAsync<ControlResponse>(stream, ResponseLimit, token);

    public static Task WriteAsync(Stream stream, ControlRequest request, CancellationToken token) =>
        WriteAsync(stream, request, RequestLimit, token);

    public static Task WriteAsync(Stream stream, ControlResponse response, CancellationToken token) =>
        WriteAsync(stream, response, ResponseLimit, token);

    private static async Task<T> ReadAsync<T>(Stream stream, int limit, CancellationToken token)
    {
        byte[] header = new byte[4];
        await stream.ReadExactlyAsync(header, token).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length < 1 || length > limit)
            throw new InvalidDataException("无效的 IPC 消息长度。");
        byte[] data = new byte[length];
        await stream.ReadExactlyAsync(data, token).ConfigureAwait(false);
        try
        {
            return JsonSerializer.Deserialize<T>(data, Options) ?? throw new JsonException();
        }
        catch (JsonException error)
        {
            throw new InvalidDataException("无效的 IPC 消息格式。", error);
        }
    }

    private static async Task WriteAsync<T>(Stream stream, T message, int limit, CancellationToken token)
    {
        byte[] data = JsonSerializer.SerializeToUtf8Bytes(message, Options);
        if (data.Length > limit)
            throw new InvalidDataException("IPC 消息过长。");
        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, data.Length);
        await stream.WriteAsync(header, token).ConfigureAwait(false);
        await stream.WriteAsync(data, token).ConfigureAwait(false);
    }
}
