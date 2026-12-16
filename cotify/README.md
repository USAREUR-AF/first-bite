# cotify

Turns decoded records into Cursor-on-Target (CoT) events, the format TAK and
many other tactical displays read.

The crate knows no message format. A mapping, supplied as configuration, names
the fields of a decoded message that give the event its identifier, its type
and its position:

```yaml
uid: [station_id]                 # field values joined with "_"
type:                             # CoT type; either a constant…
  value: "a-f-G"
# …or looked up from a field:
# type: { field: affiliation, values: { "Hostile": "a-h-A" }, default: "a-u-A" }
position:
  geodetic: [latitude, longitude, altitude]   # degrees, degrees, metres HAE
  # or: ecef: [x, y, z]                        # metres, WGS 84 Earth-centred
stale_minutes: 60                 # optional, default 60
form: event                       # optional, default event; or flat
```

| Key | Meaning |
|---|---|
| `uid` | One or more field names. Their values, joined with `_`, become the event `uid`. |
| `type.value` | The CoT type for every event. |
| `type.field`, `type.values`, `type.default` | The CoT type is `values[<value of field>]`, or `default` when the value is not listed. |
| `position.geodetic` | Three field names: latitude and longitude in degrees, altitude in metres above the WGS 84 ellipsoid. |
| `position.ecef` | Three field names: WGS 84 Earth-centred, Earth-fixed x, y, z in metres. Converted to latitude, longitude and height. |
| `time_source` | `conversion` (default) uses the time the event is built. `capture` uses the record's epoch seconds and nanoseconds. A missing or invalid capture timestamp is an error. The event time and stale time must fall in years 0001 through 9999. |
| `stale_minutes` | Explicit lifetime in minutes from the selected event time. Defaults to 60 minutes when neither lifetime option is present. |
| `message_rate_hz` | Optional positive whole-number message rate. When `stale_minutes` is absent, the lifetime is one message interval rounded up to a millisecond. Replay speed has no effect on lifetime. |
| `form` | `event` (default): a complete CoT 2.0 event with a `<point>` element. `flat`: one unclosed `<event>` start tag with the position as attributes, which is what releases before this key wrote. |

The two forms, for the same message:

```xml
<!-- form: event -->
<event version="2.0" uid="KX7" type="a-f-G" time="…" start="…" stale="…" how="m-g" access="Undefined"><point lat="64.8378" lon="-147.7164" hae="136.5" ce="9999999" le="9999999"/><detail/></event>

<!-- form: flat -->
<event version="2.0" uid="KX7" type="a-f-G" time="…" start="…" stale="…" how="m-g" point="h-e" lat="64.8378" lon="-147.7164" hae="136.5" detail="a-f-G-U-C">
```

`time` and `start` use the selected event time, which is also published as
`cot_datetime`. Full events include `access="Undefined"` for the CoT
base-event schema. `ce` and `le` are always `9999999`, the CoT value for an
error that is not known.

For `form: event`, optional details map decoded fields or constants:

```yaml
detail:
  callsign: { field: station_id }
  group: { field: affiliation, values: { friendly: Cyan }, default: White }
  sender_software: { value: first-bite }
  recipient: { field: destination }
```

Each detail accepts `value` for a constant or `field` for a scalar from the
message. Optional `values` translates the field through a lookup. Optional
`default` handles missing, null, empty, unmatched, non-scalar, or XML 1.0-invalid
values. If no valid value resolves, the event is still emitted with that element
omitted. Details use `contact`, `__group`,
`takv`, and `marti/dest` respectively. The recipient element labels the
intended recipient in the event. Sink destinations still select where
first-bite sends it.

Field values may be JSON numbers (the form `mind` publishes) or decimal
strings (a version 1 record). A field that is missing, null or not a number where a number is needed
is an error that names the field.

## Use

```rust
let mapping: cotify::Mapping = serde_norway::from_str(yaml)?;
let cot_json = cotify::record_to_cot(&mapping, record_json)?;
```

`record_json` is one published record; its `message` object holds the decoded
fields. The result is a JSON object:

```json
{"cot_datetime": "2026-03-04T12:00:00+00:00", "cot_xml_string": "<event version=\"2.0\" uid=\"KX7\" type=\"a-f-G\" …><point …/><detail/></event>"}
```

`flow` applies a mapping to a ZeroMQ topic through a subpub with
`subtype: "cot"`; see [`flow/config/subpubs.example.yml`](../flow/config/subpubs.example.yml).
