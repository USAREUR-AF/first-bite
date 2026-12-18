//! Files merged into one section, and packets put in time order, as the
//! mergecap and reordercap manual pages describe them. Expected files are
//! built block by block.

mod vectors;

use capfile::{reorder, Error, Merge, MergeInterfaces, MergeOptions, Reader, Record};
use vectors::{block, epb, idb, if_tsresol, nrb, pcap, shb, Order, END_OF_OPTIONS};

const O: Order = Order::Little;

fn named(name: &str) -> Vec<u8> {
    idb(O, 65535, &[(2, name.as_bytes()), END_OF_OPTIONS])
}

fn packet(interface: u32, micros: u64, fill: u8) -> Vec<u8> {
    epb(O, interface, micros, &[fill; 6], 6, &[])
}

/// An interface statistics block without options.
fn statistics(interface: u32) -> Vec<u8> {
    let mut body = O.u32(interface).to_vec();
    body.extend([0; 8]);
    block(O, 5, &body)
}

fn simple() -> Vec<u8> {
    let mut body = O.u32(4).to_vec();
    body.extend([7; 4]);
    block(O, 3, &body)
}

fn merge(files: &[Vec<u8>], options: &MergeOptions) -> Result<Vec<u8>, (usize, Error)> {
    let readers = files
        .iter()
        .map(|f| Reader::new(&f[..]).expect("reader"))
        .collect();
    let mut out = Vec::new();
    for r in Merge::new(readers, options).map_err(|e| (e.input, e.source))? {
        out.extend_from_slice(r.map_err(|e| (e.input, e.source))?.bytes());
    }
    // What is written reads back, every block parsed.
    read_all(&out);
    Ok(out)
}

fn read_all(bytes: &[u8]) -> Vec<Record> {
    let records: Vec<Record> = Reader::new(bytes)
        .expect("reader")
        .collect::<Result<_, _>>()
        .expect("reads");
    for r in &records {
        assert!(!matches!(r.view(), capfile::View::Unparsed { .. }), "{r:?}");
    }
    records
}

fn with(interfaces: MergeInterfaces) -> MergeOptions {
    MergeOptions {
        interfaces,
        ..MergeOptions::default()
    }
}

#[test]
fn packets_are_merged_by_time_and_the_first_file_wins_a_tie() {
    let a = [shb(O, &[]), named("a"), packet(0, 1, 1), packet(0, 5, 2)].concat();
    let b = [shb(O, &[]), named("b"), packet(0, 1, 3), packet(0, 4, 4)].concat();
    assert_eq!(
        merge(&[a, b], &MergeOptions::default()).unwrap(),
        [
            shb(O, &[]),
            named("a"),
            named("b"),
            packet(0, 1, 1),
            packet(1, 1, 3),
            packet(1, 4, 4),
            packet(0, 5, 2),
        ]
        .concat()
    );
}

#[test]
fn appended_files_follow_one_another_whatever_their_times() {
    let a = [shb(O, &[]), named("a"), packet(0, 9, 1)].concat();
    let b = [shb(O, &[]), named("a"), packet(0, 1, 2)].concat();
    let options = MergeOptions {
        append: true,
        ..MergeOptions::default()
    };
    assert_eq!(
        merge(&[a, b], &options).unwrap(),
        [shb(O, &[]), named("a"), packet(0, 9, 1), packet(0, 1, 2)].concat()
    );
}

#[test]
fn times_are_compared_across_interface_resolutions() {
    let (code, nano) = if_tsresol(9);
    let nano = idb(O, 65535, &[(code, &nano), END_OF_OPTIONS]);
    let a = [shb(O, &[]), nano.clone(), packet(0, 2_000, 1)].concat(); // 2 us
    let b = [shb(O, &[]), named("b"), packet(0, 1, 2)].concat();
    assert_eq!(
        merge(&[a, b], &MergeOptions::default()).unwrap(),
        [
            shb(O, &[]),
            nano,
            named("b"),
            packet(1, 1, 2),
            packet(0, 2_000, 1)
        ]
        .concat()
    );
}

#[test]
fn interfaces_merge_by_the_mode_chosen() {
    // Two equal descriptions in one file, and the same two in the other.
    let a = [shb(O, &[]), named("x"), named("x"), packet(1, 1, 1)].concat();
    let b = [shb(O, &[]), named("x"), named("x"), packet(1, 2, 2)].concat();
    let files = [a, b];
    let x = || named("x");
    for (mode, interfaces, numbers) in [
        (MergeInterfaces::None, 4, [1, 3]),
        (MergeInterfaces::All, 2, [1, 1]),
        (MergeInterfaces::Any, 1, [0, 0]),
    ] {
        let mut expected = shb(O, &[]);
        expected.extend((0..interfaces).flat_map(|_| x()));
        expected.extend(packet(numbers[0], 1, 1));
        expected.extend(packet(numbers[1], 2, 2));
        assert_eq!(merge(&files, &with(mode)).unwrap(), expected, "{mode:?}");
    }
}

#[test]
fn mode_all_copies_every_interface_when_the_first_ones_differ() {
    // b has one more interface before its first packet.
    let a = [shb(O, &[]), named("x"), packet(0, 1, 1)].concat();
    let b = [shb(O, &[]), named("x"), named("y"), packet(1, 2, 2)].concat();
    let expected = [
        shb(O, &[]),
        named("x"),
        named("x"),
        named("y"),
        packet(0, 1, 1),
        packet(2, 2, 2),
    ]
    .concat();
    assert_eq!(merge(&[a, b], &MergeOptions::default()).unwrap(), expected);
}

#[test]
fn mode_all_merges_later_interfaces_only_if_the_first_ones_merged() {
    let late = |first: &str, t: u64| {
        [
            shb(O, &[]),
            named(first),
            packet(0, t, 1),
            named("late"),
            packet(1, t + 1, 2),
        ]
        .concat()
    };
    assert_eq!(
        merge(&[late("x", 1), late("x", 3)], &MergeOptions::default()).unwrap(),
        [
            shb(O, &[]),
            named("x"),
            packet(0, 1, 1),
            named("late"),
            packet(1, 2, 2),
            packet(0, 3, 1),
            packet(1, 4, 2),
        ]
        .concat()
    );
    let apart = merge(&[late("x", 1), late("y", 3)], &MergeOptions::default()).unwrap();
    let interfaces = read_all(&apart)
        .iter()
        .filter(|r| r.bytes()[0] == 1)
        .count();
    assert_eq!(interfaces, 4);
}

#[test]
fn every_section_of_a_file_is_renumbered_with_its_statistics() {
    let a = [
        shb(O, &[(1, b"gone"), END_OF_OPTIONS]),
        named("a"),
        packet(0, 1, 1),
        shb(O, &[]),
        named("b"),
        packet(0, 2, 2),
        statistics(0),
    ]
    .concat();
    assert_eq!(
        merge(&[a], &MergeOptions::default()).unwrap(),
        [
            shb(O, &[]),
            named("a"),
            packet(0, 1, 1),
            named("b"),
            packet(1, 2, 2),
            statistics(1),
        ]
        .concat()
    );
}

#[test]
fn pcap_files_are_merged_with_pcapng_files() {
    let a = pcap(O, false, 65535, &[(0, 3, &[1; 6], 6)]);
    let b = [shb(O, &[]), named("b"), packet(0, 2, 2)].concat();
    assert_eq!(
        merge(&[a, b], &MergeOptions::default()).unwrap(),
        [
            shb(O, &[]),
            idb(O, 65535, &[]),
            named("b"),
            packet(1, 2, 2),
            packet(0, 3, 1),
        ]
        .concat()
    );
}

#[test]
fn a_snaplen_cuts_packets_and_a_comment_is_written_if_it_fits() {
    let a = [shb(O, &[]), named("a"), packet(0, 1, 1)].concat();
    let mut options = MergeOptions {
        snaplen: Some(4),
        comment: Some("made of a".into()),
        ..MergeOptions::default()
    };
    assert_eq!(
        merge(std::slice::from_ref(&a), &options).unwrap(),
        [
            shb(O, &[(1, b"made of a"), END_OF_OPTIONS]),
            named("a"),
            epb(O, 0, 1, &[1; 4], 6, &[]),
        ]
        .concat()
    );
    options.comment = Some("c".repeat(65536));
    assert!(merge(&[a], &options).unwrap().starts_with(&shb(O, &[])));
}

#[test]
fn blocks_marked_not_to_be_copied_are_left_out_and_others_kept() {
    let names = nrb(O, &[(1, &[192, 0, 2, 1, b'h', 0])], &[]);
    let copied = block(O, 0x0000_0BAD, &[1, 0, 0, 0, 9, 9, 9, 9]);
    let private = block(O, 0x4000_0BAD, &[1, 0, 0, 0, 9, 9, 9, 9]);
    let a = [
        shb(O, &[]),
        named("a"),
        names.clone(),
        copied.clone(),
        private,
        packet(0, 1, 1),
    ]
    .concat();
    assert_eq!(
        merge(&[a], &MergeOptions::default()).unwrap(),
        [shb(O, &[]), named("a"), names, copied, packet(0, 1, 1)].concat()
    );
}

#[test]
fn a_file_that_cannot_join_the_section_is_named() {
    let a = [shb(O, &[]), named("a"), packet(0, 1, 1)].concat();
    let big = [shb(Order::Big, &[]), idb(Order::Big, 0, &[])].concat();
    let (input, e) = merge(&[a.clone(), big], &MergeOptions::default()).unwrap_err();
    assert_eq!(input, 1);
    assert!(e.to_string().contains("byte order"), "{e}");

    let simple_on_b = [shb(O, &[]), named("b"), simple()].concat();
    let (input, e) = merge(&[a.clone(), simple_on_b], &MergeOptions::default()).unwrap_err();
    assert_eq!(input, 1);
    assert!(e.to_string().contains("simple packet"), "{e}");

    let mut cut = a.clone();
    cut.truncate(a.len() - 2);
    let (input, _) = merge(&[a, cut], &MergeOptions::default()).unwrap_err();
    assert_eq!(input, 1);
}

fn reordered(file: &[u8]) -> (Vec<u8>, bool) {
    let out = reorder(read_all(file)).expect("reorders");
    let bytes: Vec<u8> = out
        .records
        .iter()
        .flat_map(|r| r.bytes().to_vec())
        .collect();
    read_all(&bytes);
    (bytes, out.was_in_order)
}

#[test]
fn a_pcap_file_is_put_in_time_order() {
    let p = |t: u32, d: &'static [u8]| (t, 0, d, 2);
    let file = pcap(
        O,
        true,
        100,
        &[p(3, b"aa"), p(1, b"bb"), p(3, b"cc"), p(2, b"dd")],
    );
    assert_eq!(
        reordered(&file),
        (
            pcap(
                O,
                true,
                100,
                &[p(1, b"bb"), p(2, b"dd"), p(3, b"aa"), p(3, b"cc")]
            ),
            false
        )
    );
}

#[test]
fn a_file_in_order_is_given_back_as_it_is() {
    let mut header = shb(O, &[]);
    header[16..24].copy_from_slice(&77i64.to_le_bytes());
    let file = [
        header,
        named("a"),
        packet(0, 1, 1),
        simple(),
        statistics(0),
        packet(0, 1, 2),
    ]
    .concat();
    assert_eq!(reordered(&file), (file, true));
}

#[test]
fn sections_out_of_order_become_one() {
    let names = nrb(O, &[(1, &[192, 0, 2, 1, b'h', 0])], &[]);
    let comment = [(1, &b"kept"[..]), END_OF_OPTIONS];
    let mut header = shb(O, &comment);
    header[16..24].copy_from_slice(&77i64.to_le_bytes());
    let file = [
        header,
        named("a"),
        packet(0, 5, 1),
        simple(),
        statistics(0),
        shb(O, &[]),
        named("b"),
        packet(0, 2, 2),
        names.clone(),
    ]
    .concat();
    let expected = [
        shb(O, &comment),
        named("a"),
        named("b"),
        names,
        packet(1, 2, 2),
        packet(0, 5, 1),
        simple(),
        statistics(0),
    ]
    .concat();
    assert_eq!(reordered(&file), (expected, false));
}
