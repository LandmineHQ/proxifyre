using System.ComponentModel;

namespace ProxiFyre;

/// <summary>
/// Single source of truth for the WinDivert capture contract: the kernel filter
/// for each layer this relay opens, and the driver queue parameters applied to
/// those handles.
///
/// Every filter is deliberately narrow. The kernel evaluates it before a packet
/// or flow event reaches user mode, so a filter that is too wide is not a
/// cosmetic defect: it turns into per-packet receive and parse work on the
/// capture thread. The flow filter in particular restricts itself to the two
/// transport protocols and the two lifecycle events this relay consumes, and
/// skips inbound and loopback flows that can never be attributed to an outbound
/// relay target.
/// </summary>
internal static class WinDivertProfile
{
    /// <summary>
    /// NETWORK layer capture filter. <c>Fragments</c> is still required at open
    /// time: a filter match on a fragmented datagram only delivers the first
    /// fragment unless the handle asks for the rest.
    /// </summary>
    internal const string NetworkCaptureFilter = "outbound and !loopback and (tcp or udp)";

    /// <summary>
    /// FLOW layer capture filter.
    ///
    /// The previous filter was <c>event == ESTABLISHED or event == DELETED</c>,
    /// which delivered every inbound, loopback and ICMP flow on the machine and
    /// then discarded them in <c>ReceiveLoop</c>. Filtering in the kernel keeps
    /// the user-mode queue for the flows that can actually be attributed.
    /// </summary>
    internal const string FlowCaptureFilter =
        "outbound and !loopback and (protocol == 6 or protocol == 17) " +
        "and (event == ESTABLISHED or event == DELETED)";

    internal const string NetworkLayerName = "network";
    internal const string FlowLayerName = "flow";

    // NETWORK queue: the capture loop must not block on a busy interface. A
    // 16k packet / 16 MiB queue absorbs a burst while the processing queue
    // catches up; a shorter queue silently drops packets under load.
    internal const ulong NetworkQueueLength = 16384;
    internal const ulong NetworkQueueTimeMilliseconds = 2000;
    internal const ulong NetworkQueueSizeBytes = 16 * 1024 * 1024;

    // FLOW queue: events are small, but a burst of short-lived connections can
    // arrive faster than the attribution thread drains them.
    internal const ulong FlowQueueLength = 16384;
    internal const ulong FlowQueueTimeMilliseconds = 2000;

    /// <summary>
    /// Opens the NETWORK capture handle used by the router, the broker and the
    /// diagnostics. Callers own the returned handle.
    /// </summary>
    internal static WinDivertHandle OpenNetworkHandle(Action<string>? warningLog = null)
    {
        var handle = WinDivertNative.Open(
            NetworkCaptureFilter,
            WinDivertLayer.Network,
            priority: 0,
            WinDivertOpenFlags.Fragments);
        try
        {
            ConfigureQueue(
                handle,
                NetworkLayerName,
                NetworkQueueLength,
                NetworkQueueTimeMilliseconds,
                NetworkQueueSizeBytes,
                warningLog);
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Opens the FLOW event handle. Sniff and receive-only are required: this
    /// relay observes flow lifecycle events, it never drops or reinjects them.
    /// </summary>
    internal static WinDivertHandle OpenFlowHandle(Action<string>? warningLog = null)
    {
        var handle = WinDivertNative.Open(
            FlowCaptureFilter,
            WinDivertLayer.Flow,
            priority: 0,
            WinDivertOpenFlags.Sniff | WinDivertOpenFlags.ReceiveOnly);
        try
        {
            ConfigureQueue(
                handle,
                FlowLayerName,
                FlowQueueLength,
                FlowQueueTimeMilliseconds,
                queueSizeBytes: 0,
                warningLog);
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Applies queue parameters to an already open handle. Every failure is a
    /// real degradation, so it is reported as a warning naming the parameter and
    /// the layer instead of being discarded.
    /// </summary>
    internal static void ConfigureQueue(
        WinDivertHandle handle,
        string layerName,
        ulong queueLength,
        ulong queueTimeMilliseconds,
        ulong queueSizeBytes,
        Action<string>? warningLog = null)
    {
        TrySetQueueParameter(handle, layerName, WinDivertParameter.QueueLength, queueLength, warningLog);
        TrySetQueueParameter(handle, layerName, WinDivertParameter.QueueTime, queueTimeMilliseconds, warningLog);
        if (queueSizeBytes > 0)
        {
            TrySetQueueParameter(handle, layerName, WinDivertParameter.QueueSize, queueSizeBytes, warningLog);
        }
    }

    private static void TrySetQueueParameter(
        WinDivertHandle handle,
        string layerName,
        WinDivertParameter parameter,
        ulong value,
        Action<string>? warningLog)
    {
        if (WinDivertNative.TrySetParameter(handle, parameter, value, out var error))
        {
            return;
        }

        warningLog?.Invoke(
            $"WinDivert {layerName} queue parameter {parameter} could not be set to {value}: " +
            $"{WinDivertErrorCatalog.SymbolFor(error)}" +
            (error == 0 ? string.Empty : $" ({new Win32Exception(error).Message})") +
            ". Capture continues with the driver default, which may drop packets under load.");
    }
}
