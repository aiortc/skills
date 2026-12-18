import contextlib
import importlib.util
import io
import os
import runpy
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).parents[1] / "skills/web-standards/scripts/spec.py"
module_spec = importlib.util.spec_from_file_location("spec", SCRIPT)
spec = importlib.util.module_from_spec(module_spec)
module_spec.loader.exec_module(spec)

# These documents are made up, as the real ones have their own licenses.
RFC = """\
RFC 99999                     Teapot Protocol               January 2030

Abstract

   This document describes teapots.

Table of Contents

   1.  Introduction . . . . . . . . . . . . . . . . . . . . . . . .   1
   2.  Handles  . . . . . . . . . . . . . . . . . . . . . . . . . .   1

1.  Introduction

   A teapot MUST be short.

Example                      Informational                      [Page 1]
\f
RFC 99999                     Teapot Protocol               January 2030

1.1.  Scope

   This covers teapots, including self-
   heating ones.

2.  Handles

   There is one handle.

10.  Spouts

   There is one spout.  It is found on the side of the teapot which is

Example                      Informational                      [Page 2]
\f
RFC 99999                     Teapot Protocol               January 2030

   opposite the handle.

Example                      Informational                      [Page 3]
\f
RFC 99999                     Teapot Protocol               January 2030

   Tea is poured from it.

Appendix A.  Examples

   None.

A.1.  Figure

Pot  ^ Lid
     v Base

Acknowledgments

   Thanks to the potters.

Authors' Addresses

   A. Potter
"""

# ReSpec closes its elements, and wraps headings.
RESPEC = """\
<!DOCTYPE html><html><head><title>Teapots</title>
<style>p { color: red }</style></head><body>
<h1>Teapots</h1>
<dl><dt>This version:</dt><dd>
<a href="https://www.w3.org/TR/2030/REC-teapot-20300102/">link</a></dd></dl>
<nav id="toc"><ol><li><a><bdi class="secno">1. </bdi>Brewing</a></li></ol></nav>
<section><div class="header-wrapper"><h2 id="x1"><bdi class="secno">1. </bdi>
Brewing</h2></div>
<p>To <em>brew</em>, see section <a><bdi class="secno">2. </bdi>Pouring</a>:</p>
<ol><li><p>Let <var>water</var> be hot.</p></li>
<li><p>Run these steps:</p><ul><li>Wait.</li></ul></li></ol>
<pre class="idl"><span class="idlHeader">WebIDL</span>    interface Teapot {
      undefined brew();
    };</pre>
<table><tr><th>State</th><th>Meaning</th></tr>
<tr><td><code>hot</code></td><td><p>The tea is ready.</p></td></tr></table>
</section>
<section><h2><bdi class="secno">2. </bdi>Pouring</h2>
<fieldset><label>Show Current</label></fieldset>
<p>The tea <del>MAY </del><ins>MUST </ins>be poured<ins></ins>.</p>
<ins><h3><bdi class="secno">2.1 </bdi>Milk</h3><p>Add 2<sup>3</sup> drops.</p></ins>
<del><h3><bdi class="secno">2.2 </bdi>Sugar</h3></del>
</section>
<div class="dfn-panel"><div>Permalink</div></div>
<script>brew()</script>
</body></html>
"""

# Bikeshed leaves out optional end tags.
BIKESHED = """\
<!doctype html><html><body>
<h2 class="heading settled" id="cups"><span class="secno">3. </span>
<span class="content">Cups</span><a class="self-link" href="#cups"></a></h2>
<p>A cup has:
<dl><dt>size<dd>A number.<dt>color<dd><p>A string.<p>It is optional.</dl>
<ol><li>First.<li>Second.</ol>
"""


class SpecTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.cache = Path(directory.name) / "cache"
        patcher = patch.object(spec, "CACHE_DIR", self.cache)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_main(self, *args: str, pages: dict[str, str]) -> str:
        """
        Run the script against the given pages, and return what it prints.
        """

        def urlopen(request, timeout):
            self.urls.append(request.full_url)
            if request.full_url not in pages:
                raise urllib.error.URLError("not found")
            return io.BytesIO(pages[request.full_url].encode())

        self.urls: list[str] = []
        output = io.StringIO()
        with (
            patch("sys.argv", ["spec.py", *args]),
            patch("urllib.request.urlopen", urlopen),
            contextlib.redirect_stdout(output),
        ):
            spec.main()
        return output.getvalue()

    def test_bikeshed(self) -> None:
        self.assertEqual(
            spec.W3CConverter().convert(BIKESHED),
            """\
3. Cups

   A cup has:

   size

       A number.

   color

       A string.

       It is optional.

    1. First.

    2. Second.
""",
        )

    def test_broken_pipe(self) -> None:
        self.cache.mkdir()
        (self.cache / "rfc99999.txt").write_text(RFC)
        # The script looks for its cache again, as it is loaded again.
        cache = self.cache.rename(self.cache.with_name("web-standards"))
        with (
            tempfile.TemporaryFile("w") as output,
            patch.dict(os.environ, {"XDG_CACHE_HOME": str(cache.parent)}),
            patch("sys.argv", ["spec.py", "rfc99999", "1"]),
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

    def test_draft(self) -> None:
        url = "https://www.ietf.org/archive/id/draft-teapot-01.txt"
        output = self.run_main("draft-teapot-01", "2", pages={url: RFC})
        self.assertEqual(output, "2.  Handles\n\n   There is one handle.\n")

    def test_draft_without_version(self) -> None:
        with self.assertRaises(SystemExit) as cm:
            self.run_main("draft-teapot", pages={})
        self.assertIn("unsupported name 'draft-teapot'", str(cm.exception))
        self.assertEqual(self.urls, [])

    def test_respec(self) -> None:
        url = "https://www.w3.org/TR/2030/REC-teapot-20300102/"
        output = self.run_main("rec-teapot-20300102", "1", pages={url: RESPEC})
        self.assertEqual(
            output,
            """\
1. Brewing

   To brew, see section 2. Pouring:

    1. Let water be hot.

    2. Run these steps:

         * Wait.

   interface Teapot {
     undefined brew();
   };

   State | Meaning

   hot | The tea is ready.
""",
        )

    def test_respec_amendments(self) -> None:
        url = "https://www.w3.org/TR/2030/REC-teapot-20300102/"
        output = self.run_main("REC-teapot-20300102", "2", pages={url: RESPEC})
        self.assertEqual(
            output,
            """\
2. Pouring

   The tea {-MAY -}{+MUST +}be poured.

2.1 {+Milk

   Add 2^3 drops.+}

   {-2.2 Sugar-}
""",
        )

    def test_respec_find(self) -> None:
        url = "https://www.w3.org/TR/2030/REC-teapot-20300102/"
        output = self.run_main(
            "REC-teapot-20300102", "--find", "tea", pages={url: RESPEC}
        )
        self.assertEqual(
            output,
            """\
(front matter)
   Teapots

1. Brewing
   interface Teapot {
   hot | The tea is ready.

2. Pouring
   The tea {-MAY -}{+MUST +}be poured.
""",
        )

        output = self.run_main(
            "REC-teapot-20300102", "--find", "drops", pages={url: RESPEC}
        )
        self.assertEqual(output, "2.1 {+Milk\n   Add 2^3 drops.+}\n")

    def test_respec_toc(self) -> None:
        url = "https://www.w3.org/TR/2030/REC-teapot-20300102/"
        output = self.run_main("REC-teapot-20300102", "--toc", pages={url: RESPEC})
        self.assertEqual(output, "1. Brewing\n2. Pouring\n2.1 {+Milk\n")

    def test_rfc_appendix(self) -> None:
        url = "https://www.rfc-editor.org/rfc/rfc99999.txt"
        for number in ("A.1", "a.1", "A.1.", "Appendix A.1", "appendix a.1"):
            with self.subTest(number=number):
                output = self.run_main("rfc99999", number, pages={url: RFC})
                self.assertEqual(output, "A.1.  Figure\n\nPot  ^ Lid\n     v Base\n")

    def test_rfc_closing_headings(self) -> None:
        for heading in (
            "Acknowledgement",
            "Acknowledgements",
            "Acknowledgments",
            "Author's Address",
            "Authors' Addresses",
            "Contributors",
            "Editor's Address",
            "Full Copyright Statement",
            "Index",
            "Informative References",
            "Intellectual Property",
            "Normative References",
            "References",
        ):
            with self.subTest(heading=heading):
                lines = ["1.  Pots", "", "   Text.", "", heading, "", "   More."]
                self.assertEqual(spec.section(lines, "1"), "1.  Pots\n\n   Text.")

        # A numbered heading, or a longer line, does not close the document.
        lines = ["1.  Pots", "", "Index ::= INTEGER", "", "2.  References", "", "   X."]
        self.assertEqual(spec.section(lines, "1"), "1.  Pots\n\nIndex ::= INTEGER")
        self.assertEqual(spec.section(lines, "2"), "2.  References\n\n   X.")

    def test_rfc_contents_at_column_0(self) -> None:
        lines = [
            "1. Pots ............................2",
            "   1.1. Lids .......................2",
            "Appendix A. Examples . . . . . . . 3",
            "",
            "1.  Pots",
            "",
            "   Text.",
            "",
            "Appendix A.  Examples",
            "",
            "   None.",
        ]
        self.assertEqual(spec.headings(lines), [(4, "1"), (8, "A")])
        self.assertEqual(spec.section(lines, "1"), "1.  Pots\n\n   Text.")

    def test_rfc_continues(self) -> None:
        for previous, line, expected in (
            ("   The pot is", "   made of clay.", True),
            # The sentence is finished.
            ("   The pot is clay.", "   made elsewhere", False),
            # A new sentence, list item or indentation.
            ("   The pot is", "   Made of clay.", False),
            ("   The pot is", "   o  made of clay.", False),
            ("   The pot is", "      made of clay.", False),
        ):
            with self.subTest(previous=previous, line=line):
                self.assertEqual(spec.continues(previous, line), expected)

    def test_rfc_find(self) -> None:
        url = "https://www.rfc-editor.org/rfc/rfc99999.txt"
        output = self.run_main("rfc99999", "--find", "TEA", pages={url: RFC})
        self.assertEqual(
            output,
            """\
(front matter)
   This document describes teapots.

1.  Introduction
   A teapot MUST be short.

1.1.  Scope
   This covers teapots, including self-

10.  Spouts
   There is one spout.  It is found on the side of the teapot which is
   Tea is poured from it.
""",
        )

    def test_rfc_find_across_lines(self) -> None:
        url = "https://www.rfc-editor.org/rfc/rfc99999.txt"
        for text, expected in (
            # A line break, a page break or a hyphen at the end of a line.
            (
                "including  self-heating",
                "1.1.  Scope\n"
                "   This covers teapots, including self-\n"
                "   heating ones.\n",
            ),
            (
                "teapot which is opposite",
                "10.  Spouts\n"
                "   There is one spout.  It is found on the side of the teapot"
                " which is\n"
                "   opposite the handle.\n",
            ),
        ):
            with self.subTest(text=text):
                output = self.run_main("rfc99999", "--find", text, pages={url: RFC})
                self.assertEqual(output, expected)

    def test_rfc_find_headings(self) -> None:
        url = "https://www.rfc-editor.org/rfc/rfc99999.txt"
        for text, expected in (
            # A heading is not repeated, nor found in the table of contents.
            ("handles", "2.  Handles\n"),
            ("none", "Appendix A.  Examples\n   None.\n"),
            ("lid", "A.1.  Figure\nPot  ^ Lid\n"),
            # The closing parts are not in the last section.
            (
                "potter",
                "Acknowledgments\n   Thanks to the potters.\n\n"
                "Authors' Addresses\n   A. Potter\n",
            ),
        ):
            with self.subTest(text=text):
                output = self.run_main("rfc99999", "--find", text, pages={url: RFC})
                self.assertEqual(output, expected)

    def test_rfc_find_nothing(self) -> None:
        url = "https://www.rfc-editor.org/rfc/rfc99999.txt"
        with self.assertRaises(SystemExit) as cm:
            self.run_main("rfc99999", "--find", "kettle", pages={url: RFC})
        self.assertEqual(str(cm.exception), "spec: 'kettle' not found")

        with self.assertRaises(SystemExit) as cm:
            self.run_main("rfc99999", "--find", " ", pages={url: RFC})
        self.assertEqual(str(cm.exception), "spec: nothing to find")

    def test_rfc_is_cached(self) -> None:
        url = "https://www.rfc-editor.org/rfc/rfc99999.txt"
        path = self.cache / "rfc99999.txt"
        output = self.run_main("RFC 99999", pages={url: RFC})
        self.assertEqual(output, f"{path}\n")
        self.assertEqual(path.read_text(), RFC)
        self.assertEqual(self.urls, [url])

        self.run_main("rfc99999", pages={})
        self.assertEqual(self.urls, [])

    def test_rfc_options_conflict(self) -> None:
        for args in (
            ("1", "--toc"),
            ("1", "--find", "pot"),
            ("--toc", "--find", "pot"),
        ):
            with self.subTest(args=args):
                with (
                    self.assertRaises(SystemExit) as cm,
                    contextlib.redirect_stderr(io.StringIO()) as stderr,
                ):
                    self.run_main("rfc99999", *args, pages={})
                self.assertEqual(cm.exception.code, 2)
                self.assertIn("not allowed with argument", stderr.getvalue())
                self.assertEqual(self.urls, [])

    def test_rfc_not_found(self) -> None:
        with self.assertRaises(SystemExit) as cm:
            self.run_main("rfc99999", pages={})
        self.assertIn("could not fetch", str(cm.exception))
        self.assertFalse(self.cache.exists())

    def test_rfc_page_breaks(self) -> None:
        url = "https://www.rfc-editor.org/rfc/rfc99999.txt"
        output = self.run_main("rfc99999", "10", pages={url: RFC})
        self.assertEqual(
            output,
            """\
10.  Spouts

   There is one spout.  It is found on the side of the teapot which is
   opposite the handle.

   Tea is poured from it.
""",
        )

    def test_rfc_section(self) -> None:
        url = "https://www.rfc-editor.org/rfc/rfc99999.txt"
        output = self.run_main("rfc99999", "1", pages={url: RFC})
        self.assertIn("A teapot MUST be short.", output)
        self.assertIn("1.1.  Scope", output)
        self.assertNotIn("[Page 1]", output)
        self.assertNotIn("January 2030", output)
        self.assertNotIn("Handles", output)
        self.assertNotIn("Spouts", output)

        with self.assertRaises(SystemExit) as cm:
            self.run_main("rfc99999", "7", pages={})
        self.assertIn("no section 7 found", str(cm.exception))

    def test_rfc_toc(self) -> None:
        url = "https://www.rfc-editor.org/rfc/rfc99999.txt"
        output = self.run_main("rfc99999", "--toc", pages={url: RFC})
        self.assertEqual(
            output.splitlines(),
            [
                "1.  Introduction",
                "1.1.  Scope",
                "2.  Handles",
                "10.  Spouts",
                "Appendix A.  Examples",
                "A.1.  Figure",
            ],
        )

    def test_w3c_short_name(self) -> None:
        url = "https://www.w3.org/TR/teapot/"
        output = self.run_main("teapot", pages={url: RESPEC})
        self.assertEqual(output, "REC-teapot-20300102\n")
        self.assertFalse(self.cache.exists())

        for args in (("1",), ("--toc",), ("--find", "tea")):
            with self.subTest(args=args):
                with self.assertRaises(SystemExit) as cm:
                    self.run_main("teapot", *args, pages={url: RESPEC})
                self.assertIn("use its version REC-teapot-20300102", str(cm.exception))

        with self.assertRaises(SystemExit) as cm:
            self.run_main("teapot", pages={url: "<p>Nothing here.</p>"})
        self.assertIn("no dated version found", str(cm.exception))

        with self.assertRaises(SystemExit) as cm:
            self.run_main("teapot", pages={})
        self.assertIn(f"could not fetch {url}", str(cm.exception))

    def test_w3c_text_after_list(self) -> None:
        self.assertEqual(
            spec.W3CConverter().convert(
                "<div>Serve:<ul><li>Hot.</li></ul>or cold."
                "<pre>pour()<br>drink()</pre></div>"
            ),
            """\
   Serve:

     * Hot.

   or cold.

   pour()
   drink()
""",
        )


if __name__ == "__main__":
    unittest.main()
