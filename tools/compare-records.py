#!/usr/bin/env python3
"""Compare two finite streams of decoded first-bite JSON Lines records."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def collect_sources(args, directory):
    """Run both capture sources concurrently before comparing finite recordings."""
    paths = []
    children = []
    try:
        for side, source in (("baseline", args.baseline), ("candidate", args.candidate)):
            kind, _, value = source.partition(":")
            if kind not in ("pcap", "iface", "mock"):
                paths.append(source)
                continue
            if not value or not args.dictionary:
                raise ValueError(f"{side}: {kind}: requires a source and --dictionary")
            path = Path(directory) / f"{side}.jsonl"
            command = [args.mind, "--dictionary", args.dictionary, "--records-file", str(path)]
            if kind == "pcap":
                command.extend(("--pcap-file", value))
            else:
                if args.capture_seconds is None:
                    raise ValueError(f"{side}: live sources require --capture-seconds")
                command.extend(("--capture-seconds", str(args.capture_seconds)))
                if kind == "mock":
                    command.extend(("--mock", "--mock-address", value))
                else:
                    command.extend(("--", value))
            log = path.with_suffix(".log")
            with log.open("wb") as output:
                child = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
            children.append((side, child, log))
            paths.append(path)
        for side, child, log in children:
            status = child.wait()
            if status:
                with log.open("rb") as output:
                    output.seek(max(0, log.stat().st_size - 4096))
                    diagnostic = output.read().decode("utf-8", errors="replace").strip()
                raise ValueError(f"{side}: mind exited with status {status}\n{diagnostic}")
        return paths
    finally:
        for _, child, _ in children:
            if child.poll() is None:
                child.kill()
                child.wait()


def read_records(path, fields):
    records = {}
    dictionaries = set()
    with open(path, encoding="utf-8-sig") as lines:
        for number, line in enumerate(lines, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                if not isinstance(record, dict) or not isinstance(record.get("message"), dict):
                    raise ValueError("expected a decoded record with a message object")
                dictionary = (record.get("dictionary"), record.get("dictionary_version"))
                if not all(isinstance(value, str) and value for value in dictionary):
                    raise ValueError("expected dictionary and dictionary_version")
                dictionaries.add(dictionary)
                values = []
                for field in fields:
                    value = record
                    for part in field.split("."):
                        if not isinstance(value, dict) or part not in value:
                            raise ValueError(f"missing key field {field!r}")
                        value = value[part]
                    if type(value) not in (str, int, float, bool):
                        raise ValueError(f"expected a scalar key field {field!r}")
                    values.append(value)
                key = json.dumps(values, ensure_ascii=False, allow_nan=False)
                if key in records:
                    raise ValueError(f"duplicate key {key}; select a unique composite key")
                records[key] = record
            except ValueError as error:
                raise ValueError(f"{path}:{number}: {error}") from error
    return records, dictionaries


def field_differences(left, right, path=()):
    if isinstance(left, dict) and isinstance(right, dict):
        for name in sorted(left.keys() | right.keys()):
            field = (*path, name)
            if name not in left:
                yield {"path": field, "after": right[name]}
            elif name not in right:
                yield {"path": field, "before": left[name]}
            else:
                yield from field_differences(left[name], right[name], field)
    elif isinstance(left, list) and isinstance(right, list):
        for index, (before, after) in enumerate(zip(left, right)):
            yield from field_differences(before, after, (*path, index))
        for index in range(len(right), len(left)):
            yield {"path": (*path, index), "before": left[index]}
        for index in range(len(left), len(right)):
            yield {"path": (*path, index), "after": right[index]}
    elif type(left) is not type(right) or left != right:
        yield {"path": path, "before": left, "after": right}


def timestamp_ns(record, key):
    stamp = record.get("timestamp")
    if isinstance(stamp, dict):
        seconds = stamp.get("secs_since_epoch")
        nanos = stamp.get("nanos_since_epoch")
        if type(seconds) is int and type(nanos) is int and 0 <= nanos < 1_000_000_000:
            return seconds * 1_000_000_000 + nanos
    raise ValueError(f"invalid capture timestamp for key {key}")


def compare(left, right, late_ms):
    report = {
        "missing": [json.loads(key) for key in left if key not in right],
        "extra": [json.loads(key) for key in right if key not in left],
        "reordered": [],
        "late": [],
        "changed": [],
    }
    left_order = [key for key in left if key in right]
    right_positions = {key: index for index, key in enumerate(key for key in right if key in left)}
    for index, key in enumerate(left_order):
        decoded_key = json.loads(key)
        if index != right_positions[key]:
            report["reordered"].append({
                "key": decoded_key, "before": index + 1, "after": right_positions[key] + 1,
            })
        fields = list(field_differences(left[key]["message"], right[key]["message"]))
        if fields:
            report["changed"].append({"key": decoded_key, "fields": fields})
        if late_ms is not None:
            delay_ns = timestamp_ns(right[key], key) - timestamp_ns(left[key], key)
            if delay_ns > late_ms * 1_000_000:
                report["late"].append({"key": decoded_key, "delay_ns": delay_ns})
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", help="baseline JSON Lines file, pcap:FILE, iface:NAME, or mock:ADDR")
    parser.add_argument("candidate", help="candidate JSON Lines file, pcap:FILE, iface:NAME, or mock:ADDR")
    parser.add_argument("--key", action="append", required=True, help="dotted record field, repeatable")
    parser.add_argument("--late-ms", type=int, help="maximum delay in milliseconds on synchronized clocks")
    parser.add_argument("--dictionary", help="dictionary directory used by both capture sources")
    parser.add_argument("--mind", default="mind", help="path to the mind executable")
    parser.add_argument("--capture-seconds", type=int, help="observation window for each live source")
    args = parser.parse_args()
    if args.late_ms is not None and args.late_ms < 0:
        parser.error("--late-ms must be nonnegative")
    if args.capture_seconds is not None and args.capture_seconds < 1:
        parser.error("--capture-seconds must be positive")
    try:
        with tempfile.TemporaryDirectory(prefix="first-bite-compare-") as directory:
            baseline, candidate = collect_sources(args, directory)
            left, left_dictionaries = read_records(baseline, args.key)
            right, right_dictionaries = read_records(candidate, args.key)
        dictionaries = left_dictionaries | right_dictionaries
        if len(dictionaries) > 1:
            raise ValueError("both streams must use the same dictionary and version")
        report = compare(left, right, args.late_ms)
        rendered = json.dumps({
            "key_fields": args.key,
            "dictionary": next(iter(dictionaries), None),
            "late_threshold_ms": args.late_ms,
            **report,
        }, indent=2, allow_nan=False)
    except (OSError, ValueError) as error:
        print(f"compare-records: {error}", file=sys.stderr)
        return 2
    print(rendered)
    print(", ".join(f"{len(items)} {name}" for name, items in report.items()), file=sys.stderr)
    return int(any(report.values()))


if __name__ == "__main__":
    sys.exit(main())
