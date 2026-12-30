#!/usr/bin/env python3
"""
Query the results of the QUIC interop runner, and download the logs of a test.

  interop.py results --implementation quic-go
                           list the failures of the latest run
  interop.py history --implementation quic-go
                           show which results change from run to run
  interop.py compare --base 2030-01-01T10:00 --reasons
                           list the new failures of the latest run
  interop.py fetch --server quic-go --client ngtcp2 --test C1 --out logs
                           download the logs of a test
  interop.py timeline logs/server/qlog/0123.sqlog
                           print the packets of a downloaded qlog

Tests are given by abbreviation or by name, e.g. C1 or handshakecorruption.
"""

import argparse
import contextlib
import datetime
import http.client
import json
import os
import re
import shutil
import sys
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

BASE_URL = "https://interop.seemann.io/logs/quic"
USER_AGENT = "quic-interop-runner-skill/1.0"

# The end of output.txt which is read first when looking for a failure reason.
TAIL_SIZE = 65536
# The runner logs one of these after the output of the containers, and before the
# reason for the failure.
END_OF_CONTAINERS = re.compile(r"Container exits: |Test failed: took longer than ")
LOG_LINE = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+ (.*)")
# Runner lines which say nothing about why a test failed: informational messages,
# docker compose output (indented, or time="...") and dumps of packets (dicts).
NOISE = re.compile(
    r"\{|\s|time=|Using the (client|server)'s key log|At least one QUIC packet could"
    r"|Check of downloaded files succeeded|Server saw these |Command:|Requests:"
    r"|Generated random file|$"
)

SYMBOLS = {"succeeded": ".", "failed": "F", "unsupported": "u"}

# The qlog events which "timeline" prints unless --all is given.
TIMELINE_EVENTS = {
    "connection_closed",
    "connection_started",
    "connection_state_updated",
    "key_discarded",
    "key_updated",
    "packet_dropped",
    "packet_lost",
    "packet_received",
    "packet_sent",
}

# A result, by client, server and test abbreviation.
Key = tuple[str, str, str]


def open_url(url: str, headers: dict[str, str] | None = None):
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, **(headers or {})}
    )
    # The timeout is for each read, so it does not limit slow downloads.
    return urllib.request.urlopen(request, timeout=60)


def load_json(path: str):
    with open_url(f"{BASE_URL}/{path}") as response:
        return json.load(response)


def load_run(run: str) -> dict:
    return load_json(f"{run}/result.json")


def test_names(run: dict) -> dict[str, str]:
    """
    Return the names of the tests and measurements, by abbreviation.
    """
    names = {abbr: test["name"] for abbr, test in run["tests"].items()}
    for entries in run["measurements"]:
        names.update((entry["abbr"], entry["name"]) for entry in entries)
    return names


def find_test(runs: list[dict], test: str) -> str:
    """
    Return the abbreviation of a test, given its abbreviation or its name.
    """
    names = {abbr: name for run in runs for abbr, name in test_names(run).items()}
    for abbr, name in names.items():
        if test in (abbr, name):
            return abbr
    known = ", ".join(f"{abbr} ({name})" for abbr, name in names.items())
    sys.exit(f"interop: unknown test {test}, expected one of: {known}")


def run_entries(run: dict) -> dict[Key, dict]:
    """
    Return the entries of a run's results and measurements.

    A run which was cut short has fewer of them.
    """
    pairs = [(c, s) for c in run["clients"] for s in run["servers"]]
    return {
        (client, server, entry["abbr"]): entry
        for kind in ("results", "measurements")
        for (client, server), entries in zip(pairs, run[kind])
        for entry in entries
    }


def check_implementations(runs: list[dict], args: argparse.Namespace) -> None:
    clients = dict.fromkeys(name for run in runs for name in run["clients"])
    servers = dict.fromkeys(name for run in runs for name in run["servers"])
    for name, known in (
        (args.client, clients),
        (args.server, servers),
        (args.implementation, servers | clients),
    ):
        if name is not None and name not in known:
            sys.exit(f"interop: unknown {name}, expected one of: {', '.join(known)}")


def is_selected(key: Key, args: argparse.Namespace) -> bool:
    client, server, _ = key
    return (
        args.client in (None, client)
        and args.server in (None, server)
        and args.implementation in (None, client, server)
    )


def symbols(found_by_run: list[dict[Key, dict]], key: Key) -> str:
    """
    Return one character per run, for the results of the same test.
    """
    return "".join(
        SYMBOLS[found[key]["result"]] if key in found else "-" for found in found_by_run
    )


def describe_key(key: Key) -> str:
    client, server, abbr = key
    return f"{abbr:4} client={client:<10} server={server:<10}"


def describe_run(run: dict) -> str:
    start = datetime.datetime.fromtimestamp(run["start_time"], datetime.timezone.utc)
    return f"{run['log_dir']} (started {start:%Y-%m-%d %H:%M} UTC)"


def find_reason(lines: list[str]) -> str:
    """
    Return the runner's last meaningful message, or the containers' exit codes if
    there is none, as when the client failed.
    """
    reason, exits = "", ""
    for line in lines:
        match = LOG_LINE.match(line)
        if match is None:
            continue
        message = match[1]
        if message.startswith("Container exits: "):
            exits = re.sub(r"b'(\\x1b\[K)?|'", "", message)
        elif not NOISE.match(message):
            reason = message
    return (reason or exits or "no reason found")[:200]


def failure_reason(run: str, key: Key, name: str) -> str:
    """
    Read why a test failed from the end of its output.txt, which can reach tens of
    megabytes as it lists every datagram.
    """
    client, server, _ = key
    url = f"{BASE_URL}/{run}/{server}_{client}/{name}/output.txt"
    lines: list[str] = []
    try:
        for headers in ({"Range": f"bytes=-{TAIL_SIZE}"}, None):
            with open_url(url, headers) as response:
                text = response.read().decode(errors="replace")
            lines = text.split("\n")
            if END_OF_CONTAINERS.search(text):
                break
    except (OSError, http.client.HTTPException) as exc:
        return f"could not read output.txt: {exc}"
    return find_reason(lines)


def print_results(args: argparse.Namespace) -> None:
    run = load_run(args.run)
    check_implementations([run], args)
    abbr = args.test and find_test([run], args.test)
    print(f"Run {describe_run(run)}")
    counts = dict.fromkeys(SYMBOLS, 0)
    for key, entry in run_entries(run).items():
        if not is_selected(key, args) or abbr not in (None, key[2]):
            continue
        counts[entry["result"]] += 1
        # Without a test there are hundreds of results, so only show the failures.
        if abbr is not None or entry["result"] == "failed":
            line = f"{describe_key(key)} {entry['result']} {entry.get('details', '')}"
            print(line.rstrip())
    print(", ".join(f"{count} {result}" for result, count in counts.items()))


def print_history(args: argparse.Namespace) -> None:
    runs = []
    for name in load_json("logs.json"):
        try:
            runs.append(load_run(name))
        except urllib.error.HTTPError as exc:
            print(f"Skipping run {name}: {exc}")
    if not runs:
        sys.exit("interop: no runs found")
    check_implementations(runs, args)
    abbr = args.test and find_test(runs, args.test)

    entries = [
        {
            key: entry
            for key, entry in run_entries(run).items()
            if is_selected(key, args) and abbr in (None, key[2])
        }
        for run in runs
    ]
    for run, found in zip(runs, entries):
        results = [entry["result"] for entry in found.values()]
        counts = ", ".join(f"{results.count(result)} {result}" for result in SYMBOLS)
        print(f"Run {describe_run(run)}: {counts}")

    print("\nOne column per run: . succeeded, F failed, u unsupported, - no result")
    for key in dict.fromkeys(key for found in entries for key in found):
        # Without a test, only show the results which failed at least once.
        if abbr is not None or "F" in symbols(entries, key):
            print(f"{describe_key(key)} {symbols(entries, key)}")


def print_comparison(args: argparse.Namespace) -> None:
    run = load_run(args.run)
    check_implementations([run], args)
    bases = [load_run(base) for base in args.base]
    # The runs to compare with, then the run itself.
    entries = [
        {key: e for key, e in run_entries(r).items() if is_selected(key, args)}
        for r in [*bases, run]
    ]

    print("Runs: " + ", ".join(describe_run(r) for r in [*bases, run]))
    print("\nFailure rate per test (failed / failed + succeeded):")
    names = test_names(run)
    for abbr in names:
        line = f"{abbr:4}"
        for found in entries:
            results = [e["result"] for key, e in found.items() if key[2] == abbr]
            failed = results.count("failed")
            total = failed + results.count("succeeded")
            line += f"  {failed:4}/{total:<4} {100 * failed / max(total, 1):5.1f}%"
        print(line)

    new_failures = [
        (key, entry)
        for key, entry in entries[-1].items()
        if entry["result"] == "failed" and "." in symbols(entries, key)
    ]
    print(f"\nFailed, but succeeded in at least one base run: {len(new_failures)}")
    for key, entry in new_failures:
        line = f"{describe_key(key)} {symbols(entries, key)}"
        if "details" in entry:
            # The logs of a measurement are in one directory per repetition.
            name = names[key[2]]
            line += f" {entry['details'] or f'see {name}/<repetition>/output.txt'}"
        elif args.reasons:
            line += f" {failure_reason(run['log_dir'], key, names[key[2]])}"
        print(line, flush=True)


def download_directory(url: str, out: Path, include_captures: bool) -> None:
    out.mkdir(parents=True, exist_ok=True)
    with open_url(url) as response:
        html = response.read().decode()
    # The names cannot lead out of the directory, whatever the page contains.
    for name, slash in re.findall(r'href="\./(?!\.\.?/?")([^"/\\]+)(/?)"', html):
        if slash:
            download_directory(f"{url}{name}/", out / name, include_captures)
        elif include_captures or not name.endswith(".pcap"):
            with open_url(url + name) as response, open(out / name, "wb") as fp:
                shutil.copyfileobj(response, fp)
            print(f"{(out / name).stat().st_size:>10} {out / name}", flush=True)


def fetch(args: argparse.Namespace) -> None:
    run = load_run(args.run)
    check_implementations([run], args)
    name = test_names(run)[find_test([run], args.test)]
    # "latest" can change while downloading.
    url = f"{BASE_URL}/{run['log_dir']}/{args.server}_{args.client}/{name}/"
    print(f"Downloading {url}")
    download_directory(url, args.out, args.pcap)


def parse_wall_clock(text: str) -> float:
    """
    Return the time in milliseconds since the epoch.
    """
    # Python 3.10 only accepts 3 or 6 decimals, and no "Z".
    match = re.fullmatch(r"([^.]+?)(\.\d+)?(Z|[+-]\d\d:\d\d)", text)
    if match is None:
        return 0
    date, fraction, offset = match.groups()
    parsed = datetime.datetime.fromisoformat(date + offset.replace("Z", "+00:00"))
    return (parsed.timestamp() + float(fraction or 0)) * 1000


def read_qlog(path: Path) -> tuple[list[dict], float]:
    """
    Return the events of a qlog, and the time to add to theirs to get milliseconds
    since the epoch.
    """
    text = path.read_text(errors="replace")
    trace, events = {}, []
    if text.startswith("\x1e"):
        # JSON-SEQ: a header, then one record per event.
        header, *records = text.split("\x1e")[1:]
        trace = json.loads(header).get("trace", {})
        for record in records:
            # The last record is incomplete if the program was killed.
            with contextlib.suppress(json.JSONDecodeError):
                events.append(json.loads(record))
    else:
        with contextlib.suppress(json.JSONDecodeError):
            trace = json.loads(text)["traces"][0]
            events = trace["events"]
    # The events of the oldest drafts are lists.
    if not events or not isinstance(events[0], dict):
        sys.exit(f"interop: {path} is incomplete, or not in a supported format")

    reference = trace.get("common_fields", {}).get("reference_time", 0)
    if isinstance(reference, dict):
        reference = parse_wall_clock(reference.get("wall_clock_time", ""))
    return events, float(reference)


def describe_frame(frame: dict) -> str:
    frame_type = frame.get("frame_type", "?")
    if frame_type == "ack":
        ranges = " ".join(
            str(r[0]) if r[0] == r[-1] else f"{r[0]}-{r[-1]}"
            for r in frame.get("acked_ranges", [])
        )
        return f"ack({ranges})"
    raw = frame.get("raw", {})
    length = frame.get("length", raw.get("payload_length", raw.get("length")))
    if frame_type == "crypto":
        return f"crypto(off={frame.get('offset', 0)},len={length})"
    if frame_type == "stream":
        fin = ",fin" if frame.get("fin") else ""
        return (
            f"stream(id={frame.get('stream_id')},off={frame.get('offset', 0)},"
            f"len={length}{fin})"
        )
    if frame_type == "new_connection_id":
        return f"new_connection_id(seq={frame.get('sequence_number')})"
    if frame_type == "connection_close":
        error = frame.get("error_code", frame.get("error"))
        return f"connection_close(error={error},{frame.get('reason', '')!r})"
    if "stream_id" in frame:
        return f"{frame_type}(id={frame['stream_id']})"
    return frame_type


def describe_event(name: str, data: dict) -> str:
    if not name.startswith("packet_"):
        return json.dumps(data, separators=(",", ":"))
    header = data.get("header", {})
    packet_type = header.get("packet_type", "")
    packet_number = header.get("packet_number", "")
    line = f"{packet_type:9} {packet_number!s:>4}"
    if name in ("packet_lost", "packet_dropped"):
        return f"{line} {data.get('trigger', '')}"
    length = data.get("raw", {}).get("length", "")
    frames = " ".join(describe_frame(frame) for frame in data.get("frames", []))
    return f"{line} {length!s:>5} {frames}"


def timeline(events: list[dict], reference: float, show_all: bool) -> Iterator[str]:
    for event in events:
        name = event["name"].split(":")[-1]
        if not show_all and name not in TIMELINE_EVENTS:
            continue
        time = event["time"] + reference
        if time > 1e12:
            date = datetime.datetime.fromtimestamp(time / 1000, datetime.timezone.utc)
            when = f"{date:%H:%M:%S.%f}"
        else:
            when = f"{time:15.3f}"
        yield f"{when} {name:24} {describe_event(name, event['data'])}".rstrip()


def print_timeline(args: argparse.Namespace) -> None:
    events, reference = read_qlog(args.qlog)
    for line in timeline(events, reference, args.all):
        print(line)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    selection = argparse.ArgumentParser(add_help=False)
    selection.add_argument("--client", help="only this client")
    selection.add_argument("--server", help="only this server")
    selection.add_argument(
        "--implementation", help="only this implementation, as client or server"
    )

    results = commands.add_parser(
        "results", parents=[selection], help="show the results of a run"
    )
    results.add_argument("--test", help="show every result of this test")
    results.add_argument("--run", default="latest")
    results.set_defaults(function=print_results)

    history = commands.add_parser(
        "history", parents=[selection], help="show the results of all recent runs"
    )
    history.add_argument("--test", help="show every result of this test")
    history.set_defaults(function=print_history)

    compare = commands.add_parser(
        "compare", parents=[selection], help="find the new failures of a run"
    )
    compare.add_argument(
        "--base", action="append", required=True, help="earlier run, may be repeated"
    )
    compare.add_argument("--run", default="latest")
    compare.add_argument(
        "--reasons", action="store_true", help="read why each test failed"
    )
    compare.set_defaults(function=print_comparison)

    download = commands.add_parser("fetch", help="download the logs of a test")
    download.add_argument("--client", required=True)
    download.add_argument("--server", required=True)
    download.add_argument("--test", required=True)
    download.add_argument("--run", default="latest")
    download.add_argument("--out", required=True, type=Path)
    download.add_argument(
        "--pcap", action="store_true", help="include the packet captures"
    )
    download.set_defaults(function=fetch, implementation=None)

    show = commands.add_parser("timeline", help="print the packets of a qlog")
    show.add_argument("qlog", type=Path, help="qlog file, as JSON or JSON-SEQ")
    show.add_argument("--all", action="store_true", help="print every event")
    show.set_defaults(function=print_timeline)

    args = parser.parse_args()
    try:
        args.function(args)
        sys.stdout.flush()
    except BrokenPipeError:
        # The reader, such as "head", has all it wants.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except urllib.error.HTTPError as exc:
        sys.exit(f"interop: could not fetch {exc.url}: {exc}")
    except (OSError, http.client.HTTPException) as exc:
        sys.exit(f"interop: {exc}")


if __name__ == "__main__":
    main()
