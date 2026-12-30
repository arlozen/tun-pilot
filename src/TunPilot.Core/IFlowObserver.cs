namespace TunPilot.Core;

/// <summary>每个出口连接独占一个观察者，按顺序通知已发出的数据和待交给本机的数据。
/// UDP 每次一个数据报，TCP 为去重后的连续字节，回调不能保留输入缓冲区。</summary>
public interface IFlowObserver
{
    void Sent(ReadOnlySpan<byte> data);
    void Received(ReadOnlySpan<byte> data);
}
