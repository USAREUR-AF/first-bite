//! Where frames come from: a live interface, a capture file, or a UDP socket.

use log::info;
use std::net::UdpSocket;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How the bytes of a frame start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    Ethernet,
    /// An IPv4 or IPv6 header with nothing in front of it.
    RawIp,
    /// A Linux cooked header, version 1 or 2, as a capture on the `any`
    /// interface has.
    LinuxSll,
    LinuxSll2,
}

/// One captured frame, borrowed from the source that produced it.
#[derive(Debug)]
pub struct Frame<'a> {
    pub timestamp: SystemTime,
    pub link: LinkType,
    pub data: &'a [u8],
    /// The frame's length on the link. `data` is shorter when the capture
    /// cut the frame.
    pub original_len: u32,
    /// The network interface the frame was captured on; `None` for a frame
    /// read from a file or from the mock socket.
    pub interface: Option<&'a str>,
}

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("capture: {0}")]
    Pcap(#[from] pcap::Error),
    #[error("socket: {0}")]
    Io(#[from] std::io::Error),
    #[error("link type {name} ({number}) is not supported; capture on an Ethernet, raw-IP or Linux cooked link")]
    UnsupportedLink { name: String, number: i32 },
    #[error("capture on {device} stopped: {reason}")]
    CaptureStopped { device: String, reason: String },
}

/// What a live capture has seen and lost since it started.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaptureStats {
    pub device: String,
    /// Frames the kernel matched to this capture, counted before any loss.
    /// On a loopback interface each packet is counted twice.
    pub received: u64,
    /// Frames the kernel dropped because the capture buffer was full.
    pub kernel_dropped: u64,
    /// Frames the interface or its driver dropped.
    pub interface_dropped: u64,
    /// Frames dropped in this process because the pipeline was behind.
    pub queue_dropped: u64,
    /// When the kernel's counts were read; `None` if they have not been yet.
    pub read_at: Option<Instant>,
}

impl CaptureStats {
    pub fn dropped(&self) -> u64 {
        self.kernel_dropped + self.interface_dropped + self.queue_dropped
    }
}

/// A stream of frames.
pub trait FrameSource {
    /// The next frame. `Ok(None)` means no frame arrived within the source's
    /// poll interval, or the source has ended; check [`FrameSource::finished`].
    fn next_frame(&mut self) -> Result<Option<Frame<'_>>, SourceError>;

    /// True once the source can produce no more frames.
    fn finished(&self) -> bool {
        false
    }

    /// One line for the log saying what is being read.
    fn describe(&self) -> String;

    /// Loss counters, one entry per interface. Empty for sources that cannot
    /// lose frames.
    fn stats(&mut self) -> Vec<CaptureStats> {
        Vec::new()
    }
}

/// Settings shared by every live capture.
#[derive(Debug, Clone)]
pub struct CaptureOptions {
    /// See frames addressed to other hosts. A tap or mirror port needs this.
    pub promiscuous: bool,
    /// BPF expression applied in the kernel.
    pub filter: Option<String>,
    /// Kernel capture buffer per interface, in bytes.
    pub buffer_bytes: u32,
    /// Bytes kept of each frame; `None` is libpcap's 65,535.
    pub snaplen: Option<u32>,
    /// The link type to capture with; `None` is the interface's own.
    pub link_type: Option<pcap::Linktype>,
    /// Frames, and bytes of them, that may wait for the pipeline when several
    /// interfaces are captured; more are dropped and counted.
    pub queue_frames: usize,
    pub queue_bytes: usize,
}

impl Default for CaptureOptions {
    fn default() -> Self {
        CaptureOptions {
            promiscuous: true,
            filter: None,
            buffer_bytes: 32 * 1024 * 1024,
            snaplen: None,
            link_type: None,
            queue_frames: QUEUE_FRAMES,
            queue_bytes: QUEUE_BYTES,
        }
    }
}

/// How long a live source waits for a frame before returning `Ok(None)`.
const POLL_INTERVAL: Duration = Duration::from_millis(250);

pub(crate) fn link_type(datalink: pcap::Linktype) -> Result<LinkType, SourceError> {
    match datalink {
        pcap::Linktype::ETHERNET => Ok(LinkType::Ethernet),
        pcap::Linktype::RAW | pcap::Linktype::IPV4 | pcap::Linktype::IPV6 => Ok(LinkType::RawIp),
        pcap::Linktype::LINUX_SLL => Ok(LinkType::LinuxSll),
        pcap::Linktype::LINUX_SLL2 => Ok(LinkType::LinuxSll2),
        other => Err(SourceError::UnsupportedLink {
            name: other.get_name().unwrap_or_else(|_| "unknown".to_string()),
            number: other.0,
        }),
    }
}

/// What libpcap is asked to count in the fraction of a live frame's time.
/// Only Linux is asked for nanoseconds: the pcap crate does not say when a
/// system refuses them, and the times would then be wrong.
const LIVE_PRECISION: pcap::Precision = if cfg!(target_os = "linux") {
    pcap::Precision::Nano
} else {
    pcap::Precision::Micro
};

/// The frame's time; `precision` is what its fraction counts.
fn timestamp(header: &pcap::PacketHeader, precision: pcap::Precision) -> SystemTime {
    let seconds = u64::try_from(header.ts.tv_sec).unwrap_or(0);
    let fraction = u32::try_from(header.ts.tv_usec).unwrap_or(0);
    let nanos = match precision {
        pcap::Precision::Micro => fraction.min(999_999) * 1_000,
        pcap::Precision::Nano => fraction.min(999_999_999),
    };
    UNIX_EPOCH + Duration::new(seconds, nanos)
}

/// How long an idle live capture waits before reading again. The capture is
/// non-blocking, so this bounds both the delay before the first frame after a
/// quiet spell and the time a stop request takes to be seen.
#[cfg(unix)]
const IDLE_WAIT: Duration = Duration::from_millis(1);

/// Whether the device can be captured in promiscuous mode. Linux's `any`,
/// which stands for every interface, cannot, and libpcap refuses to open it so.
pub fn accepts_promiscuous(device: &str) -> bool {
    device != "any"
}

/// Frames from a network interface.
pub struct LiveCapture {
    capture: pcap::Capture<pcap::Active>,
    link: LinkType,
    device: String,
}

impl LiveCapture {
    /// Open `device`.
    pub fn open(device: &str, options: &CaptureOptions) -> Result<Self, SourceError> {
        let promiscuous = options.promiscuous && accepts_promiscuous(device);
        if options.promiscuous && !promiscuous {
            info!(
                "capture {device}: not promiscuous: it sees only what the host's interfaces accept"
            );
        }
        let mut inactive = pcap::Capture::from_device(device)?
            .promisc(promiscuous)
            .immediate_mode(true)
            .buffer_size(i32::try_from(options.buffer_bytes).unwrap_or(i32::MAX))
            .timeout(POLL_INTERVAL.as_millis() as i32)
            .precision(LIVE_PRECISION);
        if let Some(snaplen) = options.snaplen {
            inactive = inactive.snaplen(i32::try_from(snaplen).unwrap_or(i32::MAX));
        }
        let mut capture = inactive.open()?;
        // Before the filter, which is compiled for the link type.
        if let Some(link) = options.link_type {
            capture.set_datalink(link)?;
        }
        if let Some(filter) = &options.filter {
            capture.filter(filter, true)?;
        }
        let link = link_type(capture.get_datalink())?;
        // Non-blocking: a blocking read on Linux does not return on a link
        // with no matching traffic, so a stop request would wait for the next
        // frame.
        #[cfg(unix)]
        let capture = capture.setnonblock()?;
        Ok(LiveCapture {
            capture,
            link,
            device: device.to_string(),
        })
    }

    fn capture_stats(&mut self) -> CaptureStats {
        let mut stats = CaptureStats {
            device: self.device.clone(),
            ..CaptureStats::default()
        };
        if let Ok(kernel) = self.capture.stats() {
            stats.received = u64::from(kernel.received);
            stats.kernel_dropped = u64::from(kernel.dropped);
            stats.interface_dropped = u64::from(kernel.if_dropped);
            stats.read_at = Some(Instant::now());
        }
        stats
    }
}

impl FrameSource for LiveCapture {
    fn next_frame(&mut self) -> Result<Option<Frame<'_>>, SourceError> {
        match self.capture.next_packet() {
            Ok(packet) => Ok(Some(Frame {
                timestamp: timestamp(packet.header, LIVE_PRECISION),
                link: self.link,
                data: packet.data,
                original_len: packet.header.len,
                interface: Some(&self.device),
            })),
            Err(pcap::Error::TimeoutExpired) => {
                #[cfg(unix)]
                std::thread::sleep(IDLE_WAIT);
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn describe(&self) -> String {
        format!("interface {}", self.device)
    }

    fn stats(&mut self) -> Vec<CaptureStats> {
        vec![self.capture_stats()]
    }
}

/// When a source stops before its input ends. The default is never.
#[derive(Debug, Clone, Copy, Default)]
pub struct Limits {
    pub frames: Option<u64>,
    /// Counted from the first call for a frame.
    pub duration: Option<Duration>,
}

/// A source that ends at its limits.
pub struct LimitedSource {
    inner: Box<dyn FrameSource>,
    limits: Limits,
    frames: u64,
    started: Option<Instant>,
}

impl LimitedSource {
    pub fn new(inner: Box<dyn FrameSource>, limits: Limits) -> Self {
        LimitedSource {
            inner,
            limits,
            frames: 0,
            started: None,
        }
    }

    fn reached(&self) -> bool {
        self.limits.frames.is_some_and(|most| self.frames >= most)
            || matches!((self.limits.duration, self.started),
                (Some(most), Some(started)) if started.elapsed() >= most)
    }
}

impl FrameSource for LimitedSource {
    fn next_frame(&mut self) -> Result<Option<Frame<'_>>, SourceError> {
        self.started.get_or_insert_with(Instant::now);
        if self.reached() {
            return Ok(None);
        }
        let frame = self.inner.next_frame()?;
        self.frames += u64::from(frame.is_some());
        Ok(frame)
    }

    fn finished(&self) -> bool {
        self.reached() || self.inner.finished()
    }

    fn describe(&self) -> String {
        self.inner.describe()
    }

    fn stats(&mut self) -> Vec<CaptureStats> {
        self.inner.stats()
    }
}

/// Frames that may wait between the capture threads and the pipeline, unless
/// the options say otherwise.
pub const QUEUE_FRAMES: usize = 65_536;
/// Bytes of frame data that may wait there.
/// The frame count alone would let a burst of 64 KiB frames hold 4 GiB.
pub const QUEUE_BYTES: usize = 256 * 1024 * 1024;

/// The bytes of frame data in the queue, kept under a fixed budget.
#[derive(Debug)]
struct ByteBudget {
    queued: AtomicUsize,
    limit: usize,
}

impl ByteBudget {
    fn new(limit: usize) -> Self {
        ByteBudget {
            queued: AtomicUsize::new(0),
            limit,
        }
    }

    /// Account for a frame of `bytes` about to be queued. `false` when it
    /// does not fit; nothing is then accounted.
    fn reserve(&self, bytes: usize) -> bool {
        let mut queued = self.queued.load(Ordering::Relaxed);
        loop {
            let Some(total) = queued
                .checked_add(bytes)
                .filter(|total| *total <= self.limit)
            else {
                return false;
            };
            match self.queued.compare_exchange_weak(
                queued,
                total,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(now) => queued = now,
            }
        }
    }

    /// Give back the bytes of a frame that left the queue or never entered.
    fn release(&self, bytes: usize) {
        self.queued.fetch_sub(bytes, Ordering::Relaxed);
    }
}
/// How often a capture thread refreshes its kernel counters.
const STATS_INTERVAL: Duration = Duration::from_secs(1);

struct QueuedFrame {
    timestamp: SystemTime,
    link: LinkType,
    data: Vec<u8>,
    original_len: u32,
    /// Index into the devices the capture was opened on.
    device: usize,
}

struct SharedStats {
    /// The last counts read from the kernel, with the time of the reading.
    kernel: Mutex<CaptureStats>,
    queue_dropped: AtomicU64,
}

/// Frames from several interfaces at once, in arrival order.
///
/// A passive tap presents each direction of the tapped link on its own port,
/// so seeing both directions means capturing on two interfaces. Each interface
/// has a capture thread; frames meet in one queue bounded in frames and in
/// bytes. If the pipeline falls behind, new frames are dropped and counted
/// rather than held, so a stall never grows memory without bound.
pub struct MultiCapture {
    receiver: Receiver<Result<QueuedFrame, SourceError>>,
    budget: Arc<ByteBudget>,
    current: Option<QueuedFrame>,
    devices: Vec<String>,
    stats: Vec<Arc<SharedStats>>,
}

impl MultiCapture {
    /// Open every device. Fails if any one of them cannot be opened.
    pub fn open(devices: &[String], options: &CaptureOptions) -> Result<Self, SourceError> {
        let (sender, receiver) = sync_channel(options.queue_frames);
        let budget = Arc::new(ByteBudget::new(options.queue_bytes));
        let mut stats = Vec::new();
        for (index, device) in devices.iter().enumerate() {
            let capture = LiveCapture::open(device, options)?;
            let shared = Arc::new(SharedStats {
                kernel: Mutex::new(CaptureStats {
                    device: device.clone(),
                    ..CaptureStats::default()
                }),
                queue_dropped: AtomicU64::new(0),
            });
            stats.push(Arc::clone(&shared));
            let sender = sender.clone();
            let budget = Arc::clone(&budget);
            thread::Builder::new()
                .name(format!("capture-{device}"))
                .spawn(move || capture_thread(capture, index, sender, shared, budget))?;
        }
        Ok(MultiCapture {
            receiver,
            budget,
            current: None,
            devices: devices.to_vec(),
            stats,
        })
    }
}

fn capture_thread(
    mut capture: LiveCapture,
    device: usize,
    sender: SyncSender<Result<QueuedFrame, SourceError>>,
    shared: Arc<SharedStats>,
    budget: Arc<ByteBudget>,
) {
    let mut refreshed = Instant::now();
    loop {
        let queued = match capture.next_frame() {
            // The frame is copied only once it is known to fit.
            Ok(Some(frame)) if !budget.reserve(frame.data.len()) => {
                shared.queue_dropped.fetch_add(1, Ordering::Relaxed);
                None
            }
            Ok(Some(frame)) => Some(QueuedFrame {
                timestamp: frame.timestamp,
                link: frame.link,
                data: frame.data.to_vec(),
                original_len: frame.original_len,
                device,
            }),
            Ok(None) => None,
            Err(e) => {
                // A tap that silently loses one direction is worse than one
                // that stops: report the failure to the pipeline and end.
                let _ = sender.send(Err(SourceError::CaptureStopped {
                    device: capture.device.clone(),
                    reason: e.to_string(),
                }));
                return;
            }
        };
        if let Some(frame) = queued {
            let bytes = frame.data.len();
            match sender.try_send(Ok(frame)) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    budget.release(bytes);
                    shared.queue_dropped.fetch_add(1, Ordering::Relaxed);
                }
                Err(TrySendError::Disconnected(_)) => return,
            }
        }
        if refreshed.elapsed() >= STATS_INTERVAL {
            refreshed = Instant::now();
            *shared.kernel.lock().unwrap_or_else(|e| e.into_inner()) = capture.capture_stats();
        }
    }
}

impl FrameSource for MultiCapture {
    fn next_frame(&mut self) -> Result<Option<Frame<'_>>, SourceError> {
        match self.receiver.recv_timeout(POLL_INTERVAL) {
            Ok(Ok(frame)) => {
                self.budget.release(frame.data.len());
                let frame = self.current.insert(frame);
                Ok(Some(Frame {
                    timestamp: frame.timestamp,
                    link: frame.link,
                    data: &frame.data,
                    original_len: frame.original_len,
                    interface: self.devices.get(frame.device).map(String::as_str),
                }))
            }
            Ok(Err(e)) => Err(e),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(SourceError::CaptureStopped {
                device: self.devices.join(", "),
                reason: "every capture thread has ended".to_string(),
            }),
        }
    }

    fn describe(&self) -> String {
        format!("interfaces {}", self.devices.join(", "))
    }

    fn stats(&mut self) -> Vec<CaptureStats> {
        self.stats
            .iter()
            .map(|shared| CaptureStats {
                queue_dropped: shared.queue_dropped.load(Ordering::Relaxed),
                ..shared
                    .kernel
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
            })
            .collect()
    }
}

/// Frames from a pcap or pcapng file, read once from start to end.
pub struct FileCapture {
    capture: pcap::Capture<pcap::Offline>,
    link: LinkType,
    path: String,
    finished: bool,
}

impl FileCapture {
    pub fn open(path: &Path, filter: Option<&str>) -> Result<Self, SourceError> {
        // Microsecond files are scaled.
        let mut capture = pcap::Capture::from_file_with_precision(path, pcap::Precision::Nano)?;
        if let Some(filter) = filter {
            capture.filter(filter, true)?;
        }
        let link = link_type(capture.get_datalink())?;
        Ok(FileCapture {
            capture,
            link,
            path: path.display().to_string(),
            finished: false,
        })
    }
}

impl FrameSource for FileCapture {
    fn next_frame(&mut self) -> Result<Option<Frame<'_>>, SourceError> {
        match self.capture.next_packet() {
            Ok(packet) => Ok(Some(Frame {
                timestamp: timestamp(packet.header, pcap::Precision::Nano),
                link: self.link,
                data: packet.data,
                original_len: packet.header.len,
                interface: None,
            })),
            Err(pcap::Error::NoMorePackets) => {
                self.finished = true;
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn finished(&self) -> bool {
        self.finished
    }

    fn describe(&self) -> String {
        format!("capture file {}", self.path)
    }
}

/// Ethernet frames delivered one per UDP datagram. This is the `--mock` mode:
/// it needs no capture privileges, so it runs in containers and CI.
pub struct UdpFrames {
    socket: UdpSocket,
    buffer: Vec<u8>,
    address: String,
}

impl UdpFrames {
    pub fn bind(address: &str) -> Result<Self, SourceError> {
        let socket = UdpSocket::bind(address)?;
        socket.set_read_timeout(Some(POLL_INTERVAL))?;
        Ok(UdpFrames {
            socket,
            buffer: vec![0u8; 65_535],
            address: address.to_string(),
        })
    }
}

impl FrameSource for UdpFrames {
    fn next_frame(&mut self) -> Result<Option<Frame<'_>>, SourceError> {
        match self.socket.recv_from(&mut self.buffer) {
            Ok((length, _)) => Ok(Some(Frame {
                timestamp: SystemTime::now(),
                link: LinkType::Ethernet,
                data: &self.buffer[..length],
                original_len: length as u32,
                interface: None,
            })),
            Err(e)
                if matches!(
                    e.kind(),
                    // Interrupted: a stop signal arrived during the wait.
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn describe(&self) -> String {
        format!("UDP socket {}", self.address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_queue_holds_no_more_bytes_than_its_budget() {
        let budget = ByteBudget::new(100);
        assert!(budget.reserve(60));
        assert!(!budget.reserve(41), "101 bytes fit a budget of 100");
        assert!(budget.reserve(40));
        assert!(!budget.reserve(1));
        budget.release(60);
        assert!(budget.reserve(60));
        assert!(!budget.reserve(usize::MAX), "the count wrapped");
    }

    #[test]
    fn a_full_queue_of_the_largest_frames_stays_within_the_budget() {
        let budget = ByteBudget::new(QUEUE_BYTES);
        let accepted = (0..QUEUE_FRAMES).filter(|_| budget.reserve(65_535)).count();
        assert_eq!(accepted, QUEUE_BYTES / 65_535);
        assert!(accepted < QUEUE_FRAMES);
    }
}
