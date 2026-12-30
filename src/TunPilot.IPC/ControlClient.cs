using System.IO.Pipes;
using System.Security.Principal;

namespace TunPilot.IPC;

/// <summary>仅连接本机。等待超时或断开不会撤回已送达的请求，也不自动重试。</summary>
public sealed class ControlClient(string pipeName = ControlProtocol.PipeName)
{
    public async Task<ControlResponse> SendAsync(ControlCommand command, CancellationToken cancellationToken = default)
    {
        if (!Enum.IsDefined(command))
            throw new ArgumentOutOfRangeException(nameof(command));
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        await ConnectAsync(pipe, cancellationToken).ConfigureAwait(false);
        var request = new ControlRequest(ControlProtocol.Version, Guid.NewGuid(), command.ToString());
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(45));
        try
        {
            await ControlProtocol.WriteAsync(pipe, request, deadline.Token).ConfigureAwait(false);
            var response = await ControlProtocol.ReadResponseAsync(pipe, deadline.Token).ConfigureAwait(false);
            if (response.Version != request.Version || response.RequestId != request.RequestId ||
                response.Error is null && response.Status is null)
                throw new InvalidDataException("IPC 响应版本、请求标识或内容不匹配。");
            return response;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("等待 IPC 响应超时。");
        }
    }

    // Windows 等待空闲管道时会占用工作线程。分段等待，为其他连接读写和服务端处理留出线程。
    private static async Task ConnectAsync(NamedPipeClientStream pipe, CancellationToken token)
    {
        long deadline = Environment.TickCount64 + 2000;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            int remaining = (int)(deadline - Environment.TickCount64);
            if (remaining <= 0)
                throw new TimeoutException();
            try
            {
                await pipe.ConnectAsync(Math.Min(remaining, 25), token).ConfigureAwait(false);
                return;
            }
            catch (TimeoutException)
            {
                await Task.Delay(25, token).ConfigureAwait(false);
            }
        }
    }
}
