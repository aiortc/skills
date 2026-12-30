import contextlib
import http.client
import importlib.util
import io
import json
import os
import runpy
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).parents[1] / "skills/quic-interop-runner/scripts/interop.py"
module_spec = importlib.util.spec_from_file_location("interop", SCRIPT)
interop = importlib.util.module_from_spec(module_spec)
module_spec.loader.exec_module(interop)

BASE = "https://interop.seemann.io/logs/quic"
NAMES = {"H": "handshake", "C1": "handshakecorruption", "G": "goodput"}
RESULTS = {".": "succeeded", "F": "failed", "u": "unsupported"}


def make_run(name: str, *pairs: str, **changes) -> str:
    """
    Build a result.json with the clients "ant" and "bee" and the servers "bee" and
    "cat". Each pair is given as the outcomes of H, C1 and G, e.g. ".F.".
    """

    def entries(outcomes: str, abbrs: list[str]) -> list[dict]:
        return [
            {"abbr": abbr, "name": NAMES[abbr], "result": RESULTS[outcome]}
            for abbr, outcome in zip(abbrs, outcomes)
        ]

    measurements = [entries(pair[2], ["G"]) for pair in pairs]
    for (entry,) in measurements:
        entry["details"] = "9 (± 1) kbps" if entry["result"] == "succeeded" else ""
    return json.dumps(
        {
            "log_dir": name,
            # 2030-01-01 10:00:00 UTC
            "start_time": 1893492000,
            "clients": ["ant", "bee"],
            "servers": ["bee", "cat"],
            "tests": {abbr: {"name": NAMES[abbr]} for abbr in ("H", "C1")},
            "results": [entries(pair[:2], ["H", "C1"]) for pair in pairs],
            "measurements": measurements,
            **changes,
        }
    )


RUN_1 = "2030-01-01T10:00"
RUN_2 = "2030-01-02T10:00"
PAGES = {
    f"{BASE}/logs.json": json.dumps([RUN_1, RUN_2]),
    f"{BASE}/{RUN_1}/result.json": make_run(RUN_1, "...", ".F.", "uu.", "..."),
    f"{BASE}/{RUN_2}/result.json": make_run(RUN_2, ".F.", ".F.", "uu.", ".FF"),
    f"{BASE}/latest/result.json": make_run(RUN_2, ".F.", ".F.", "uu.", ".FF"),
}


class Response(io.BytesIO):
    """
    A response which fails once it was read, if it was cut short.
    """

    cut_short = False

    def read(self, *args) -> bytes:
        if self.cut_short:
            raise http.client.IncompleteRead(b"")
        return super().read(*args)


class InteropTest(unittest.TestCase):
    maxDiff = None

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.requests: list[tuple[str, str | None]] = []

    def run_main(self, *args: str, pages: dict[str, str] = PAGES) -> str:
        """
        Run the script against the given pages, and return what it prints.
        """

        def urlopen(request, timeout):
            url, byte_range = request.full_url, request.get_header("Range")
            self.requests.append((url, byte_range))
            if url not in pages:
                error = urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO())
                self.addCleanup(error.close)
                raise error
            page = pages[url]
            if isinstance(page, Exception):
                raise page
            data = page.encode()
            if byte_range is not None:
                data = data[-int(byte_range.removeprefix("bytes=-")) :]
            response = Response(data)
            response.cut_short = page == "cut short"
            return response

        output = io.StringIO()
        with (
            patch("sys.argv", ["interop.py", *args]),
            patch("urllib.request.urlopen", urlopen),
            contextlib.redirect_stdout(output),
        ):
            interop.main()
        return output.getvalue()

    def assertExits(self, message: str, *args: str, pages=PAGES) -> None:
        with self.assertRaises(SystemExit) as cm:
            self.run_main(*args, pages=pages)
        self.assertEqual(cm.exception.code, message)

    def write_qlog(self, name: str, content: str) -> str:
        path = self.directory / name
        path.write_text(content)
        return str(path)

    def test_broken_pipe(self) -> None:
        path = self.write_qlog(
            "a.qlog",
            json.dumps(
                {"traces": [{"events": [{"name": "a", "time": 0, "data": {}}]}]}
            ),
        )
        with (
            tempfile.TemporaryFile("w") as output,
            patch("sys.argv", ["interop.py", "timeline", path]),
            patch("sys.stdout") as stdout,
        ):
            original = os.dup(output.fileno())
            self.addCleanup(os.close, original)
            stdout.fileno.return_value = output.fileno()
            # The output is buffered, so the error only shows when flushing it.
            stdout.flush.side_effect = BrokenPipeError
            runpy.run_path(str(SCRIPT), run_name="__main__")
            stdout.flush.assert_called_once_with()

            # What is still written is discarded.
            output.write("More text.")
            output.flush()
            self.assertEqual(os.fstat(original).st_size, 0)

    def test_compare(self) -> None:
        self.assertEqual(
            self.run_main("compare", "--base", RUN_1),
            f"""\
Runs: {RUN_1} (started 2030-01-01 10:00 UTC), {RUN_2} (started 2030-01-01 10:00 UTC)

Failure rate per test (failed / failed + succeeded):
H        0/3      0.0%     0/3      0.0%
C1       1/3     33.3%     3/3    100.0%
G        0/4      0.0%     1/4     25.0%

Failed, but succeeded in at least one base run: 3
C1   client=ant        server=bee        .F
C1   client=bee        server=cat        .F
G    client=bee        server=cat        .F see goodput/<repetition>/output.txt
""",
        )

    def test_compare_reasons(self) -> None:
        def log(*messages: str) -> str:
            return "".join(f"2030-01-02 10:00:00,123 {m}\n" for m in messages)

        exits = "Container exits: b'\\x1b[Kclient exited with code 1' | b'sim exited'"
        noise = "client | 2030-01-02 noise\n" * 5000
        for name, page, expected, ranges in (
            (
                "check",
                noise + log(exits, "Missing files: ['tea']", "{'frame': 1}", ""),
                "Missing files: ['tea']",
                1,
            ),
            (
                "client failed",
                noise + log(exits),
                "Container exits: client exited with code 1 | sim exited",
                1,
            ),
            (
                "timeout",
                log("Command: run", " Container sim Recreate")
                + log("Test failed: took longer than 60s.", 'time="now" level=warning'),
                "Test failed: took longer than 60s.",
                1,
            ),
            (
                "long check",
                log(exits, "Expected 2 handshakes. Got: 1", "{'frame': 1}") + noise,
                "Expected 2 handshakes. Got: 1",
                2,
            ),
            ("nothing", "", "no reason found", 2),
            (
                "cut short",
                "cut short",
                "could not read output.txt: IncompleteRead(0 bytes read)",
                1,
            ),
        ):
            with self.subTest(name=name):
                url = f"{BASE}/{RUN_2}/bee_ant/handshakecorruption/output.txt"
                self.requests.clear()
                output = self.run_main(
                    *("compare", "--base", RUN_1, "--reasons", "--client", "ant"),
                    pages=PAGES | {url: page},
                )
                self.assertEqual(
                    output.splitlines()[-1],
                    f"C1   client=ant        server=bee        .F {expected}",
                )
                self.assertEqual(
                    [r for u, r in self.requests if u == url],
                    ["bytes=-65536", None][:ranges],
                )

    def test_fetch(self) -> None:
        url = f"{BASE}/{RUN_2}/cat_bee/handshakecorruption/"
        pages = PAGES | {
            url: """\
<a href="../">up</a> <a href="?sort=name">sort</a> <a href="./client/">client</a>
<a href="./../">out</a> <a href="./..">out</a> <a href="./../../x">out</a>
<a href="./a\\b">out</a> <a href="./output.txt">output.txt</a>""",
            f"{url}client/": '<a href="./keys.log">a</a> <a href="./a.pcap">b</a>',
            f"{url}client/keys.log": "keys",
            f"{url}client/a.pcap": "packets",
            f"{url}output.txt": "output",
        }
        for args, expected in (
            ([], ["client", "client/keys.log", "output.txt"]),
            (["--pcap"], ["client", "client/a.pcap", "client/keys.log", "output.txt"]),
        ):
            with self.subTest(args=args):
                out = self.directory / f"logs{len(args)}"
                output = self.run_main(
                    *("fetch", "--client", "bee", "--server", "cat", "--test", "C1"),
                    *("--out", str(out), *args),
                    pages=pages,
                )
                self.assertIn(f"Downloading {url}\n", output)
                self.assertIn(f"         6 {out}/output.txt\n", output)
                self.assertEqual(
                    sorted(str(p.relative_to(out)) for p in out.rglob("*")), expected
                )
                self.assertEqual((out / "client/keys.log").read_text(), "keys")

    def test_history(self) -> None:
        cut_short = make_run("cut", ".F.", results=[], measurements=[])
        pages = PAGES | {
            f"{BASE}/logs.json": json.dumps(["gone", "cut", RUN_1, RUN_2]),
            f"{BASE}/cut/result.json": cut_short,
        }
        self.assertEqual(
            self.run_main("history", "--server", "cat", pages=pages),
            f"""\
Skipping run gone: HTTP Error 404: Not Found
Run cut (started 2030-01-01 10:00 UTC): 0 succeeded, 0 failed, 0 unsupported
Run {RUN_1} (started 2030-01-01 10:00 UTC): 5 succeeded, 1 failed, 0 unsupported
Run {RUN_2} (started 2030-01-01 10:00 UTC): 3 succeeded, 3 failed, 0 unsupported

One column per run: . succeeded, F failed, u unsupported, - no result
C1   client=ant        server=cat        -FF
C1   client=bee        server=cat        -.F
G    client=bee        server=cat        -.F
""",
        )

    def test_history_empty(self) -> None:
        self.assertExits(
            "interop: no runs found", "history", pages={f"{BASE}/logs.json": "[]"}
        )

    def test_history_removed(self) -> None:
        # The latest run no longer has this server, nor any measurement.
        latest = make_run(RUN_2, "...", servers=["bee"], measurements=[])
        pages = PAGES | {f"{BASE}/{RUN_2}/result.json": latest}
        output = self.run_main("history", "--server", "cat", "--test", "G", pages=pages)
        self.assertEqual(
            output.splitlines()[-2:],
            [
                "G    client=ant        server=cat        .-",
                "G    client=bee        server=cat        .-",
            ],
        )

    def test_history_test(self) -> None:
        output = self.run_main("history", "--test", "handshake")
        self.assertEqual(
            output.splitlines()[1:],
            [
                f"Run {RUN_2} (started 2030-01-01 10:00 UTC): "
                "3 succeeded, 0 failed, 1 unsupported",
                "",
                "One column per run: . succeeded, F failed, u unsupported, - no result",
                "H    client=ant        server=bee        ..",
                "H    client=ant        server=cat        ..",
                "H    client=bee        server=bee        uu",
                "H    client=bee        server=cat        ..",
            ],
        )

    def test_network_errors(self) -> None:
        url = f"{BASE}/latest/result.json"
        http_error = urllib.error.HTTPError(url, 500, "Oops", {}, io.BytesIO())
        self.addCleanup(http_error.close)
        for error, message in (
            (
                http_error,
                f"interop: could not fetch {url}: HTTP Error 500: Oops",
            ),
            (
                urllib.error.URLError("unreachable"),
                "interop: <urlopen error unreachable>",
            ),
            ("cut short", "interop: IncompleteRead(0 bytes read)"),
        ):
            with self.subTest(message=message):
                self.assertExits(message, "results", pages={url: error})

    def test_results(self) -> None:
        for args, expected in (
            (
                [],
                """\
C1   client=ant        server=bee        failed
C1   client=ant        server=cat        failed
C1   client=bee        server=cat        failed
G    client=bee        server=cat        failed
6 succeeded, 4 failed, 2 unsupported
""",
            ),
            (
                ["--implementation", "ant"],
                """\
C1   client=ant        server=bee        failed
C1   client=ant        server=cat        failed
4 succeeded, 2 failed, 0 unsupported
""",
            ),
            (
                ["--implementation", "cat", "--test", "G"],
                """\
G    client=ant        server=cat        succeeded 9 (± 1) kbps
G    client=bee        server=cat        failed
1 succeeded, 1 failed, 0 unsupported
""",
            ),
            (
                ["--client", "bee", "--test", "goodput"],
                """\
G    client=bee        server=bee        succeeded 9 (± 1) kbps
G    client=bee        server=cat        failed
1 succeeded, 1 failed, 0 unsupported
""",
            ),
        ):
            with self.subTest(args=args):
                self.assertEqual(
                    self.run_main("results", *args),
                    f"Run {RUN_2} (started 2030-01-01 10:00 UTC)\n{expected}",
                )

    def test_results_unknown(self) -> None:
        for args, message in (
            (["--client", "cat"], "unknown cat, expected one of: ant, bee"),
            (["--server", "ant"], "unknown ant, expected one of: bee, cat"),
            (["--implementation", "x"], "unknown x, expected one of: bee, cat, ant"),
            (
                ["--test", "X"],
                "unknown test X, expected one of: H (handshake), "
                "C1 (handshakecorruption), G (goodput)",
            ),
        ):
            with self.subTest(args=args):
                self.assertExits(f"interop: {message}", "results", *args)

    def test_timeline(self) -> None:
        events = [
            {"name": "transport:packet_sent", "data": {}},
            {
                "name": "quic:packet_received",
                "data": {
                    "header": {"packet_type": "1RTT", "packet_number": 7},
                    "raw": {"length": 99},
                    "frames": [
                        {"frame_type": "ack", "acked_ranges": [[1], [3, 5], [7, 7]]},
                        {"frame_type": "crypto", "offset": 1, "length": 2},
                        {"frame_type": "stream", "stream_id": 0, "length": 3},
                        {
                            "frame_type": "stream",
                            "stream_id": 4,
                            "offset": 9,
                            "raw": {"payload_length": 5, "length": 8},
                            "fin": True,
                        },
                        {"frame_type": "new_connection_id", "sequence_number": 2},
                        {"frame_type": "connection_close", "error": "oops"},
                        {"frame_type": "stop_sending", "stream_id": 8},
                        {"frame_type": "ping"},
                    ],
                },
            },
            {"name": "recovery:metrics_updated", "data": {"cwnd": 1}},
            {
                "name": "recovery:packet_lost",
                "data": {
                    "header": {"packet_type": "initial", "packet_number": 0},
                    "trigger": "time_threshold",
                },
            },
            {"name": "security:key_discarded", "data": {"key_type": "client"}},
        ]
        for time, event in enumerate(events):
            event["time"] = time
        lines = [
            "packet_sent",
            "packet_received          1RTT         7    99 ack(1 3-5 7) "
            "crypto(off=1,len=2) stream(id=0,off=0,len=3) "
            "stream(id=4,off=9,len=5,fin) new_connection_id(seq=2) "
            "connection_close(error=oops,'') stop_sending(id=8) ping",
            'metrics_updated          {"cwnd":1}',
            "packet_lost              initial      0 time_threshold",
            'key_discarded            {"key_type":"client"}',
        ]

        def qlog(reference) -> str:
            trace = {"common_fields": {"reference_time": reference}}
            return json.dumps({"traces": [{**trace, "events": events}]})

        def sequence(reference) -> str:
            trace = {"common_fields": {"reference_time": reference}}
            records = [json.dumps(r) + "\n" for r in ({"trace": trace}, *events)]
            # The program was killed while writing the last record.
            return "\x1e" + "\x1e".join([*records, '{"name": '])

        clock = {"wall_clock_time": "2030-01-01T11:00:00.123456789+01:00"}
        zulu = {"wall_clock_time": "2030-01-01T10:00:00Z"}
        relative = [f"{time:15.3f}" for time in range(5)]
        for name, content, times in (
            ("relative", qlog(0), relative),
            ("unknown epoch", sequence({"epoch": "unknown"}), relative),
            (
                "number",
                qlog(1893492000000),
                [f"10:00:00.00{time}000" for time in range(5)],
            ),
            (
                "wall clock",
                sequence(clock),
                [f"10:00:00.{123 + time}457" for time in range(5)],
            ),
            ("UTC", sequence(zulu), [f"10:00:00.00{time}000" for time in range(5)]),
        ):
            with self.subTest(name=name):
                path = self.write_qlog("a.qlog", content)
                expected = [f"{time} {line}" for time, line in zip(times, lines)]
                output = self.run_main("timeline", path, "--all")
                self.assertEqual(output.splitlines(), expected)
                output = self.run_main("timeline", path)
                del expected[2]
                self.assertEqual(output.splitlines(), expected)

    def test_timeline_unsupported(self) -> None:
        for name, content in (
            ("draft-00", '{"traces": [{"events": [[1, "transport", "x", {}]]}]}'),
            ("incomplete", '{"traces": [{"events": ['),
            ("no events", '\x1e{"trace": {}}\n'),
        ):
            with self.subTest(name=name):
                path = self.write_qlog("a.qlog", content)
                self.assertExits(
                    f"interop: {path} is incomplete, or not in a supported format",
                    *("timeline", path),
                )
