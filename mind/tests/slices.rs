//! Rotating pcap slices and their publisher. Every frame is built by hand.

use etherparse::PacketBuilder;
use mind::cli::{CaptureFormat, CompressKind};
use mind::slices::{
    check_publish, content_type, expand_key, finished_slices, Notes, PublishOptions, SliceOptions,
    SlicePublisher, SliceWriter, PCAP_CONTENT_TYPE,
};
use mind::source::SourceError;
use mind::{FileCapture, Frame, FrameSource, LimitedSource, Limits, LinkType};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mind-slices-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn udp_frame(payload: &[u8]) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4([192, 0, 2, 1], [192, 0, 2, 2], 64)
        .udp(47000, 47000);
    let mut frame = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut frame, payload).unwrap();
    frame
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_700_000_000 + seconds)
}

fn frame(data: &[u8], seconds: u64) -> Frame<'_> {
    Frame {
        timestamp: at(seconds),
        link: LinkType::Ethernet,
        data,
        original_len: data.len() as u32,
        interface: None,
    }
}

fn options(dir: &Path) -> SliceOptions {
    SliceOptions {
        dir: dir.to_path_buf(),
        prefix: "tap".to_string(),
        seconds: Some(60),
        max_bytes: None,
        keep: 100,
        aligned: false,
        packets: None,
        stop_after: None,
        format: CaptureFormat::Pcap,
        compress: CompressKind::None,
        notes: Notes::default(),
    }
}

/// (link type, [(seconds, payload)]) of a pcap file, read by hand.
fn read_pcap(path: &Path) -> (u32, Vec<(u32, Vec<u8>)>) {
    let bytes = fs::read(path).unwrap();
    assert_eq!(&bytes[..4], &0xa1b2_c3d4u32.to_le_bytes());
    let link = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
    let mut records = Vec::new();
    let mut at = 24;
    while at < bytes.len() {
        let seconds = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let length = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap()) as usize;
        records.push((seconds, bytes[at + 16..at + 16 + length].to_vec()));
        at += 16 + length;
    }
    (link, records)
}

#[test]
fn slices_are_cut_by_time_and_hold_every_frame() {
    let dir = scratch("time");
    let a = udp_frame(b"one");
    let b = udp_frame(b"two");
    let c = udp_frame(b"three");
    {
        let mut writer = SliceWriter::new(options(&dir), None).unwrap();
        writer.write(&frame(&a, 0)).unwrap();
        writer.write(&frame(&b, 59)).unwrap();
        writer.write(&frame(&c, 60)).unwrap();
    } // dropping the writer closes the last slice
    let slices = finished_slices(&dir, "tap").unwrap();
    assert_eq!(slices.len(), 2, "{slices:?}");
    assert!(slices[0]
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("tap-20231114T221320Z-"));
    let (link, first) = read_pcap(&slices[0]);
    assert_eq!(link, 1);
    assert_eq!(first, vec![(1_700_000_000, a), (1_700_000_059, b)]);
    let (_, second) = read_pcap(&slices[1]);
    assert_eq!(second, vec![(1_700_000_060, c)]);
    assert!(fs::read_dir(&dir).unwrap().all(|entry| !entry
        .unwrap()
        .path()
        .to_string_lossy()
        .ends_with(".part")));
}

#[test]
fn slices_are_cut_by_size_and_a_link_type_change() {
    let dir = scratch("size");
    let data = udp_frame(&[7u8; 100]); // 142 bytes on the wire, 158 in the file
    {
        let mut writer = SliceWriter::new(
            SliceOptions {
                seconds: None,
                max_bytes: Some(24 + 2 * 158),
                ..options(&dir)
            },
            None,
        )
        .unwrap();
        for second in 0..5 {
            writer.write(&frame(&data, second)).unwrap();
        }
        let raw = Frame {
            link: LinkType::RawIp,
            ..frame(&data[14..], 5)
        };
        writer.write(&raw).unwrap();
    }
    let slices = finished_slices(&dir, "tap").unwrap();
    let counts: Vec<usize> = slices.iter().map(|path| read_pcap(path).1.len()).collect();
    assert_eq!(counts, vec![2, 2, 1, 1]);
    assert_eq!(read_pcap(&slices[3]).0, 101);
}

#[test]
fn only_the_newest_slices_are_kept() {
    let dir = scratch("keep");
    let data = udp_frame(b"x");
    {
        let mut writer = SliceWriter::new(
            SliceOptions {
                keep: 2,
                ..options(&dir)
            },
            None,
        )
        .unwrap();
        for minute in 0..5 {
            writer.write(&frame(&data, minute * 60)).unwrap();
        }
    }
    let slices = finished_slices(&dir, "tap").unwrap();
    assert_eq!(slices.len(), 2);
    let seconds: Vec<u32> = slices.iter().map(|path| read_pcap(path).1[0].0).collect();
    assert_eq!(seconds, vec![1_700_000_180, 1_700_000_240]);
}

#[test]
fn a_quiet_link_still_closes_the_slice_and_hands_it_on() {
    let dir = scratch("tick");
    let (sender, receiver) = mpsc::channel();
    let mut writer = SliceWriter::new(options(&dir), Some(sender)).unwrap();
    let data = udp_frame(b"x");
    writer.write(&frame(&data, 0)).unwrap();
    writer.tick(at(30)).unwrap();
    assert!(receiver.try_recv().is_err());
    writer.tick(at(61)).unwrap();
    let closed = receiver.try_recv().unwrap();
    assert!(closed.exists());
    assert_eq!(read_pcap(&closed).1.len(), 1);
    writer.tick(at(500)).unwrap(); // nothing open: nothing happens
    assert!(receiver.try_recv().is_err());
}

#[test]
fn slices_are_files_libpcap_reads() {
    let dir = scratch("libpcap");
    let a = udp_frame(b"alpha");
    let b = udp_frame(b"beta");
    {
        let mut writer = SliceWriter::new(options(&dir), None).unwrap();
        writer.write(&frame(&a, 0)).unwrap();
        writer.write(&frame(&b, 1)).unwrap();
    }
    let path = &finished_slices(&dir, "tap").unwrap()[0];
    let mut source = FileCapture::open(path, Some("udp port 47000")).unwrap();
    let mut read = Vec::new();
    while let Some(frame) = source.next_frame().unwrap() {
        read.push(frame.data.to_vec());
    }
    assert_eq!(read, vec![a, b]);
}

/// One request as the test server saw it: method, path, content type, body.
type Request = (String, String, String, Vec<u8>);

/// A one-connection-at-a-time HTTP server answering each request with the
/// next status of `statuses`; it reports (method, path, content type, body).
fn server(statuses: Vec<u16>) -> (String, mpsc::Receiver<Request>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for status in statuses {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut parts = line.split_whitespace();
            let (method, path) = (
                parts.next().unwrap().to_string(),
                parts.next().unwrap().to_string(),
            );
            let (mut length, mut kind) = (0usize, String::new());
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                let header = header.trim_end();
                if header.is_empty() {
                    break;
                }
                let (name, value) = header.split_once(':').unwrap();
                match name.to_ascii_lowercase().as_str() {
                    "content-length" => length = value.trim().parse().unwrap(),
                    "content-type" => kind = value.trim().to_string(),
                    _ => {}
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let mut stream = stream;
            write!(
                stream,
                "HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            )
            .unwrap();
            sender.send((method, path, kind, body)).unwrap();
        }
    });
    (url, receiver)
}

fn publish_options(url: String, retries: u32) -> PublishOptions {
    PublishOptions {
        url,
        key: "sensor/pcap/node-1".to_string(),
        retries,
        first_wait: Duration::from_millis(10),
    }
}

#[test]
fn a_finished_slice_is_put_on_its_key_and_retried_after_an_error() {
    let dir = scratch("publish");
    let (url, requests) = server(vec![500, 200]);
    let publisher = SlicePublisher::spawn(publish_options(url, 3)).unwrap();
    {
        let mut writer = SliceWriter::new(options(&dir), Some(publisher.sender())).unwrap();
        writer.write(&frame(&udp_frame(b"x"), 0)).unwrap();
    }
    let counts = publisher.finish(Duration::from_secs(10)).unwrap();
    assert_eq!((counts.published, counts.failed), (1, 0));
    let slice = fs::read(&finished_slices(&dir, "tap").unwrap()[0]).unwrap();
    for _ in 0..2 {
        let (method, path, kind, body) = requests.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(method, "PUT");
        assert_eq!(path, "/sensor/pcap/node-1");
        assert_eq!(kind, PCAP_CONTENT_TYPE);
        assert_eq!(body, slice);
    }
}

#[test]
fn a_slice_that_keeps_failing_stays_on_disk() {
    let dir = scratch("fail");
    let (url, requests) = server(vec![503, 503]);
    let publisher = SlicePublisher::spawn(publish_options(url, 1)).unwrap();
    {
        let mut writer = SliceWriter::new(options(&dir), Some(publisher.sender())).unwrap();
        writer.write(&frame(&udp_frame(b"x"), 0)).unwrap();
    }
    let counts = publisher.finish(Duration::from_secs(10)).unwrap();
    assert_eq!((counts.published, counts.failed), (0, 1));
    assert_eq!(requests.iter().take(2).count(), 2);
    assert_eq!(finished_slices(&dir, "tap").unwrap().len(), 1);
}

#[test]
fn publish_settings_are_checked() {
    let ok = publish_options("http://127.0.0.1:8000".to_string(), 0);
    assert!(check_publish(&ok).is_ok());
    for (url, key) in [
        ("https://127.0.0.1:8000", "a/b"),
        ("not a url", "a/b"),
        ("http://127.0.0.1:8000", ""),
        ("http://127.0.0.1:8000", "/a"),
        ("http://127.0.0.1:8000", "a/"),
    ] {
        let options = PublishOptions {
            url: url.to_string(),
            key: key.to_string(),
            ..ok.clone()
        };
        assert!(check_publish(&options).is_err(), "{url} {key}");
    }
    assert_eq!(expand_key("a/b"), "a/b");
    let expanded = expand_key("sensor/pcap/{host}");
    assert!(expanded.starts_with("sensor/pcap/") && !expanded.contains('{'));
}

#[test]
fn mind_tap_only_writes_slices_from_a_capture_file() {
    // The input capture is itself written by the slice writer.
    let input = scratch("cli-input");
    {
        let mut writer = SliceWriter::new(
            SliceOptions {
                seconds: None,
                ..options(&input)
            },
            None,
        )
        .unwrap();
        for second in [0, 30, 61, 62, 130] {
            writer.write(&frame(&udp_frame(b"x"), second)).unwrap();
        }
    }
    let input_file = finished_slices(&input, "tap").unwrap().remove(0);
    let output = scratch("cli-output");
    let status = Command::new(env!("CARGO_BIN_EXE_mind"))
        .arg("--pcap-file")
        .arg(&input_file)
        .args([
            "--filter",
            "udp port 47000",
            "--tap-only",
            "--pcap-prefix",
            "radar",
        ])
        .arg("--pcap-dir")
        .arg(&output)
        .env_remove("BITE_DICT_PATH")
        .env_remove("PUBLISHER_CONFIG_PATH")
        .env_remove("SUBSCRIBER_CONFIG_PATH")
        .status()
        .unwrap();
    assert!(status.success());
    let counts: Vec<usize> = finished_slices(&output, "radar")
        .unwrap()
        .iter()
        .map(|path| read_pcap(path).1.len())
        .collect();
    assert_eq!(counts, vec![2, 2, 1]);
}

/// What `mind cap info --json` says of a file.
fn info(path: &Path) -> serde_json::Value {
    let out = Command::new(env!("CARGO_BIN_EXE_mind"))
        .args(["cap", "info", "--json"])
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()[0].clone()
}

#[test]
fn a_pcapng_slice_names_each_interface_once() {
    let dir = scratch("pcapng");
    let data = udp_frame(b"x");
    {
        let mut writer = SliceWriter::new(
            SliceOptions {
                format: CaptureFormat::Pcapng,
                ..options(&dir)
            },
            None,
        )
        .unwrap();
        for (second, interface, link) in [
            (0, "tap0", LinkType::Ethernet),
            (1, "tap1", LinkType::RawIp),
            (2, "tap0", LinkType::Ethernet),
            (60, "tap1", LinkType::RawIp),
        ] {
            let interface = Some(interface);
            let frame = Frame {
                interface,
                link,
                ..frame(&data, second)
            };
            writer.write(&frame).unwrap();
        }
    }
    let slices = finished_slices(&dir, "tap").unwrap();
    assert_eq!(slices.len(), 2, "{slices:?}");
    let names = |report: &serde_json::Value| -> Vec<(String, u64)> {
        let interfaces = report["interfaces"].as_array().unwrap().iter();
        interfaces
            .map(|i| {
                let name = i["name"].as_str().unwrap().to_string();
                (name, i["packets"].as_u64().unwrap())
            })
            .collect()
    };
    let first = info(&slices[0]);
    assert_eq!(first["format"], "pcapng");
    assert_eq!(names(&first), [("tap0".into(), 2), ("tap1".into(), 1)]);
    assert_eq!(names(&info(&slices[1])), [("tap1".into(), 1)]);
}

#[test]
fn slices_are_compressed_and_named_for_it() {
    let data = udp_frame(&[0; 1000]);
    for (format, compress, ending, says) in [
        (CaptureFormat::Pcap, CompressKind::Gzip, ".pcap.gz", "gzip"),
        (
            CaptureFormat::PcapNano,
            CompressKind::Zstd,
            ".pcap.zst",
            "zstd",
        ),
        (
            CaptureFormat::Pcapng,
            CompressKind::Lz4,
            ".pcapng.lz4",
            "lz4",
        ),
    ] {
        let dir = scratch(ending);
        {
            let mut writer = SliceWriter::new(
                SliceOptions {
                    format,
                    compress,
                    keep: 2,
                    ..options(&dir)
                },
                None,
            )
            .unwrap();
            for second in 0..240 {
                writer.write(&frame(&data, second)).unwrap();
            }
        }
        let slices = finished_slices(&dir, "tap").unwrap();
        assert_eq!(slices.len(), 2, "{slices:?}");
        for slice in &slices {
            assert!(slice.to_str().unwrap().ends_with(ending), "{slice:?}");
            let report = info(slice);
            assert_eq!(report["compression"], says);
            assert_eq!(report["packets"], 60);
            assert!(fs::metadata(slice).unwrap().len() < 10_000, "{slice:?}");
        }
    }
}

#[test]
fn the_ring_holds_only_its_own_slices() {
    let dir = scratch("ring");
    fs::create_dir_all(&dir).unwrap();
    let older = "tap-20200101T000000Z-000001.pcapng.zst";
    let others = [
        "tap-notes.pcap",
        "tap-b-20200101T000000Z-000001.pcap",
        "tap-20200101T000000Z-000001.pcap.part",
        "tap-20200101T000000Z-000001.pcap.txt",
    ];
    for name in others.iter().chain([&older]) {
        fs::write(dir.join(name), b"").unwrap();
    }
    assert_eq!(finished_slices(&dir, "tap").unwrap(), [dir.join(older)]);
    let data = udp_frame(b"x");
    {
        let mut writer = SliceWriter::new(
            SliceOptions {
                keep: 1,
                ..options(&dir)
            },
            None,
        )
        .unwrap();
        writer.write(&frame(&data, 0)).unwrap();
    }
    assert!(!dir.join(older).exists());
    for name in others {
        assert!(dir.join(name).exists(), "{name}");
    }
}

#[test]
fn the_content_type_says_what_the_bytes_are() {
    for (name, expected) in [
        ("a.pcap", PCAP_CONTENT_TYPE),
        ("a.pcap.gz", "application/gzip"),
        ("a.pcapng.zst", "application/zstd"),
        ("a.pcapng", "application/octet-stream"),
        ("a.pcap.lz4", "application/octet-stream"),
    ] {
        assert_eq!(content_type(Path::new(name)), expected, "{name}");
    }
}

#[test]
fn a_cut_frame_and_a_nanosecond_time_pass_through_to_the_slice() {
    let dir = scratch("cut");
    fs::create_dir_all(&dir).unwrap();
    // A nanosecond pcap file with one Ethernet frame, 16 of its 1500 bytes
    // captured.
    let mut input = Vec::new();
    for word in [
        0xa1b2_3c4du32,
        0x0004_0002,
        0,
        0,
        16,
        1,
        5,
        123_456_789,
        16,
        1500,
    ] {
        input.extend(word.to_le_bytes());
    }
    input.extend([7; 16]);
    let path = dir.join("in.pcap");
    fs::write(&path, &input).unwrap();
    let mut source = FileCapture::open(&path, None).unwrap();
    let mut writer = SliceWriter::new(
        SliceOptions {
            format: CaptureFormat::PcapNano,
            ..options(&dir)
        },
        None,
    )
    .unwrap();
    let frame = source.next_frame().unwrap().unwrap();
    assert_eq!(frame.timestamp, UNIX_EPOCH + Duration::new(5, 123_456_789));
    assert_eq!((frame.data.len(), frame.original_len), (16, 1500));
    writer.write(&frame).unwrap();
    writer.finish().unwrap();
    let slice = &finished_slices(&dir, "tap").unwrap()[0];
    // Equal after the file header, which has its own snaplen.
    assert_eq!(fs::read(slice).unwrap()[24..], input[24..]);
}

/// How many frames each slice of a writer holds that was given a frame at
/// each of `seconds`.
fn cut(name: &str, seconds: &[u64], change: impl FnOnce(&mut SliceOptions)) -> Vec<usize> {
    let dir = scratch(name);
    let data = udp_frame(b"x");
    let mut options = options(&dir);
    change(&mut options);
    {
        let mut writer = SliceWriter::new(options, None).unwrap();
        for &second in seconds {
            writer.write(&frame(&data, second)).unwrap();
        }
    }
    let slices = finished_slices(&dir, "tap").unwrap();
    slices.iter().map(|path| read_pcap(path).1.len()).collect()
}

#[test]
fn aligned_slices_are_cut_on_the_clock() {
    // The first frame is at 22:13:20, so the minute ends 40 seconds later.
    let seconds = [0, 39, 40, 99, 100, 95, 300];
    assert_eq!(cut("unaligned", &seconds, |_| ()), [3, 3, 1]);
    assert_eq!(cut("aligned", &seconds, |o| o.aligned = true), [2, 2, 2, 1]);
}

#[test]
fn slices_are_cut_by_frame_count() {
    let seconds = [0, 1, 2, 3, 70];
    assert_eq!(cut("packets", &seconds, |o| o.packets = Some(2)), [2, 2, 1]);
    assert_eq!(
        cut("packets-3", &seconds, |o| o.packets = Some(3)),
        [3, 1, 1]
    );
}

#[test]
fn no_slice_is_opened_after_the_last_one() {
    let seconds = [0, 1, 60, 61, 120, 121];
    let two = |o: &mut SliceOptions| o.stop_after = Some(2);
    assert_eq!(cut("stop", &seconds, two), [2, 2]);
}

/// The slices of a run on a file with a frame at each of 0 to 9 seconds.
fn run_tap(name: &str, seconds: &str, args: &[&str]) -> (Option<i32>, Vec<usize>) {
    let dir = scratch(name);
    let data = udp_frame(b"x");
    let mut input = Vec::new();
    for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65_535, 1] {
        input.extend(word.to_le_bytes());
    }
    for second in 0..10 {
        let len = data.len() as u32;
        for word in [1_700_000_000 + second, 0, len, len] {
            input.extend(word.to_le_bytes());
        }
        input.extend(&data);
    }
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("in.pcap");
    fs::write(&path, input).unwrap();
    let output = dir.join("slices");
    let status = Command::new(env!("CARGO_BIN_EXE_mind"))
        .arg("--pcap-file")
        .arg(&path)
        .arg("--pcap-dir")
        .arg(&output)
        .args(["--tap-only", "--pcap-slice-seconds", seconds])
        .args(args)
        .status()
        .unwrap();
    let slices = finished_slices(&output, "capture").unwrap_or_default();
    let counts = slices.iter().map(|path| read_pcap(path).1.len()).collect();
    (status.code(), counts)
}

#[test]
fn a_run_stops_at_its_limits() {
    assert_eq!(run_tap("run-all", "3", &[]), (Some(0), vec![3, 3, 3, 1]));
    assert_eq!(run_tap("run-c", "3", &["-c", "5"]), (Some(0), vec![3, 2]));
    let slices = ["--stop-slices", "2"];
    assert_eq!(run_tap("run-slices", "3", &slices), (Some(0), vec![3, 3]));
    let exact = ["--stop-slices", "2", "--pcap-slice-packets", "1"];
    assert_eq!(run_tap("run-exact", "3", &exact), (Some(0), vec![1, 1]));
    let aligned = ["--pcap-slice-aligned"];
    assert_eq!(run_tap("run-refused", "0", &aligned), (Some(1), vec![]));
    assert_eq!(run_tap("run-aligned", "5", &aligned), (Some(0), vec![5, 5]));
}

/// A live link: a frame every 10 ms, without end.
struct Endless(Vec<u8>);

impl FrameSource for Endless {
    fn next_frame(&mut self) -> Result<Option<Frame<'_>>, SourceError> {
        thread::sleep(Duration::from_millis(10));
        Ok(Some(frame(&self.0, 0)))
    }

    fn describe(&self) -> String {
        "a test link".into()
    }
}

#[test]
fn a_limited_source_ends_after_its_duration() {
    let limits = Limits {
        frames: None,
        duration: Some(Duration::from_millis(200)),
    };
    let mut source = LimitedSource::new(Box::new(Endless(udp_frame(b"x"))), limits);
    assert!(!source.finished());
    let started = std::time::Instant::now();
    let mut frames = 0;
    while source.next_frame().unwrap().is_some() {
        frames += 1;
    }
    assert!(source.finished());
    assert!(frames > 0);
    assert!(started.elapsed() >= Duration::from_millis(200));
}

#[test]
fn a_pcapng_slice_says_what_was_captured_and_why() {
    let dir = scratch("notes");
    let data = udp_frame(b"x");
    let notes = Notes {
        comments: vec!["first".into(), "second".into()],
        descriptions: vec![("tap1".into(), "north link".into())],
        filter: Some("udp port 47000".into()),
    };
    {
        let options = SliceOptions {
            format: CaptureFormat::Pcapng,
            notes,
            ..options(&dir)
        };
        let mut writer = SliceWriter::new(options, None).unwrap();
        for (second, interface) in [(0, "tap0"), (1, "tap1"), (60, "tap1")] {
            let frame = Frame {
                interface: Some(interface),
                ..frame(&data, second)
            };
            writer.write(&frame).unwrap();
        }
    }
    let slices = finished_slices(&dir, "tap").unwrap();
    let described = |report: &serde_json::Value| -> Vec<serde_json::Value> {
        let interfaces = report["interfaces"].as_array().unwrap().iter();
        interfaces.map(|i| i["description"].clone()).collect()
    };
    let first = info(&slices[0]);
    assert_eq!(
        described(&first),
        [serde_json::Value::Null, "north link".into()]
    );
    assert_eq!(described(&info(&slices[1])), ["north link"]);
    for slice in &slices {
        let comments = info(slice)["capture_comments"].to_string();
        assert!(comments.contains("first") && comments.contains("second"));
        let filter = b"\x0b\0\x0f\0\0udp port 47000";
        let bytes = fs::read(slice).unwrap();
        assert!(bytes.windows(filter.len()).any(|w| w == filter));
    }
}

#[test]
fn notes_that_would_be_lost_are_refused() {
    let comment = ["--pcap-comment", "why"];
    assert_eq!(run_tap("note-pcap", "3", &comment), (Some(1), vec![]));
    let describe = ["--pcap-format", "pcapng", "--pcap-describe", "eth9=north"];
    assert_eq!(run_tap("note-iface", "3", &describe).0, Some(1));
    let no_name = ["--pcap-format", "pcapng", "--pcap-describe", "=north"];
    assert_eq!(run_tap("note-name", "3", &no_name).0, Some(2));
}

#[test]
fn frames_are_read_from_standard_input() {
    let dir = scratch("stdin");
    fs::create_dir_all(&dir).unwrap();
    let example = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../examples/weather-station.pcap"
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_mind"))
        .args(["--pcap-file", "-", "--tap-only", "--pcap-dir"])
        .arg(&dir)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&fs::read(example).unwrap()).unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success());
    let slices = finished_slices(&dir, "capture").unwrap();
    let frames: usize = slices.iter().map(|path| read_pcap(path).1.len()).sum();
    assert_eq!(frames, read_pcap(Path::new(example)).1.len());
}

#[test]
fn a_frame_pcap_cannot_hold_leaves_no_file_of_its_own() {
    let dir = scratch("late");
    let data = udp_frame(b"x");
    {
        let mut writer = SliceWriter::new(options(&dir), None).unwrap();
        // Past 2106, where a pcap time ends.
        let late = 3_000_000_000;
        assert!(writer.write(&frame(&data, late)).is_err());
        assert!(writer.write(&frame(&data, late + 1)).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }
    assert_eq!(finished_slices(&dir, "tap").unwrap().len(), 1);
}

#[test]
fn a_late_frame_stays_in_its_aligned_slice() {
    let dir = scratch("late-aligned");
    let data = udp_frame(b"x");
    let mut aligned = options(&dir);
    aligned.aligned = true;
    let mut writer = SliceWriter::new(aligned, None).unwrap();
    let count = || finished_slices(&dir, "tap").unwrap().len();
    // The minute ends 40 seconds after the first frame.
    let boundary = at(40);
    writer.write(&frame(&data, 0)).unwrap();
    writer.tick(boundary).unwrap();
    writer.tick(boundary + Duration::from_millis(5)).unwrap();
    let late = Frame {
        timestamp: boundary - Duration::from_millis(1),
        ..frame(&data, 0)
    };
    writer.write(&late).unwrap();
    assert_eq!(count(), 0);
    writer.write(&frame(&data, 40)).unwrap();
    assert_eq!(count(), 1);
    // A quiet link still closes its slice.
    writer.tick(at(100)).unwrap();
    assert_eq!(count(), 1);
    writer.tick(at(101)).unwrap();
    let slices = finished_slices(&dir, "tap").unwrap();
    let counts: Vec<usize> = slices.iter().map(|path| read_pcap(path).1.len()).collect();
    assert_eq!(counts, [2, 1]);
}

#[test]
fn a_slice_is_not_sent_where_a_redirect_points() {
    let dir = scratch("redirect");
    let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
    elsewhere.set_nonblocking(true).unwrap();
    let target = format!("http://{}/taken", elsewhere.local_addr().unwrap());
    let island = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", island.local_addr().unwrap());
    thread::spawn(move || {
        // 307 asks for the same method and body at the other address.
        let (mut stream, _) = island.accept().unwrap();
        let mut request = [0; 4096];
        let _ = stream.read(&mut request).unwrap();
        write!(
            stream,
            "HTTP/1.1 307 X\r\nlocation: {target}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        )
        .unwrap();
    });
    let publisher = SlicePublisher::spawn(publish_options(url, 0)).unwrap();
    {
        let mut writer = SliceWriter::new(options(&dir), Some(publisher.sender())).unwrap();
        writer.write(&frame(&udp_frame(b"x"), 0)).unwrap();
    }
    // Followed, the redirect would wait for an answer that never comes.
    let counts = publisher.finish(Duration::from_secs(5));
    let reached = elsewhere.accept().is_ok();
    assert!(!reached, "the slice went to the address of the redirect");
    let counts = counts.expect("the redirect is an answer");
    assert_eq!((counts.published, counts.failed), (0, 1));
    assert_eq!(finished_slices(&dir, "tap").unwrap().len(), 1);
}
