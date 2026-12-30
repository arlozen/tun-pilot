using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using TunPilot.IPC;

namespace TunPilot.Service;

/// <summary>预先建立固定数量的管道实例。慢客户端只占用自己的实例，不阻塞其他状态查询。</summary>
internal sealed class ControlServer : IAsyncDisposable
{
    private const int Instances = 8;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _workers;

    public ControlServer(ServiceRuntime runtime, string name = ControlProtocol.PipeName)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var acl = new PipeSecurity();
        acl.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        if (identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            Allow(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
            Allow(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        }
        else
            Allow(identity.User!);

        void Allow(SecurityIdentifier sid) =>
            acl.AddAccessRule(new(sid, PipeAccessRights.FullControl, AccessControlType.Allow));

        List<NamedPipeServerStream> pipes = [];
        try
        {
            for (int i = 0; i < Instances; i++)
            {
                var options = PipeOptions.Asynchronous;
                if (i == 0)
                    options |= PipeOptions.FirstPipeInstance;
                pipes.Add(NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, Instances,
                    PipeTransmissionMode.Byte, options, 4096, 4096, acl));
            }
        }
        catch
        {
            foreach (var pipe in pipes)
                pipe.Dispose();
            throw;
        }
        _workers = Task.WhenAll(pipes.Select(pipe => ListenAsync(pipe, runtime, _stop.Token)));
    }

    private static async Task ListenAsync(NamedPipeServerStream pipe, ServiceRuntime runtime, CancellationToken stop)
    {
        using (pipe)
        {
            while (!stop.IsCancellationRequested)
            {
                bool connected = false;
                try
                {
                    await pipe.WaitForConnectionAsync(stop).ConfigureAwait(false);
                    connected = true;
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
                    timeout.CancelAfter(TimeSpan.FromSeconds(3));
                    ControlResponse response;
                    try
                    {
                        var request = await ControlProtocol.ReadRequestAsync(pipe, timeout.Token).ConfigureAwait(false);
                        timeout.CancelAfter(Timeout.Infinite);
                        response = await DispatchAsync(runtime, request, stop).ConfigureAwait(false);
                    }
                    catch (InvalidDataException)
                    {
                        response = new(ControlProtocol.Version, Guid.Empty, "InvalidRequest", null);
                    }
                    timeout.CancelAfter(TimeSpan.FromSeconds(3));
                    await ControlProtocol.WriteAsync(pipe, response, timeout.Token).ConfigureAwait(false);
                    // 等客户端读完并关闭，否则 Disconnect 会丢弃尚未读取的响应。
                    await pipe.ReadAsync(new byte[1], timeout.Token).ConfigureAwait(false);
                }
                catch (Exception error) when (error is IOException or OperationCanceledException)
                {
                    // 客户端断开、读写超时或宿主关闭。已执行的命令不重放。
                }
                finally
                {
                    if (connected)
                        pipe.Disconnect();
                }
            }
        }
    }

    private static Task<ControlResponse> DispatchAsync(ServiceRuntime runtime, ControlRequest request, CancellationToken stop)
    {
        string? error = request switch
        {
            { Version: not ControlProtocol.Version } => "UnsupportedVersion",
            _ when request.RequestId == Guid.Empty => "InvalidRequest",
            _ when !Enum.IsDefined(typeof(ControlCommand), request.Command) => "UnknownCommand",
            _ => null
        };
        return error is null ? runtime.HandleAsync(request, stop) :
            Task.FromResult(new ControlResponse(ControlProtocol.Version, request.RequestId, error, null));
    }

    public async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        await _workers.ConfigureAwait(false);
        _stop.Dispose();
    }
}
