import contextlib
import importlib.util
import io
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

1.  Introduction

   A teapot MUST be short.

Example                      Informational                      [Page 1]
\f
RFC 99999                     Teapot Protocol               January 2030

1.1.  Scope

   This covers teapots.

2.  Handles

   There is one handle.

10.  Spouts

   There is one spout.

Appendix A.  Examples

   None.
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

    def test_respec_toc(self) -> None:
        url = "https://www.w3.org/TR/2030/REC-teapot-20300102/"
        output = self.run_main("REC-teapot-20300102", "--toc", pages={url: RESPEC})
        self.assertEqual(output, "1. Brewing\n2. Pouring\n2.1 {+Milk\n")

    def test_rfc_is_cached(self) -> None:
        url = "https://www.rfc-editor.org/rfc/rfc99999.txt"
        path = self.cache / "rfc99999.txt"
        output = self.run_main("RFC 99999", pages={url: RFC})
        self.assertEqual(output, f"{path}\n")
        self.assertEqual(path.read_text(), RFC)
        self.assertEqual(self.urls, [url])

        self.run_main("rfc99999", pages={})
        self.assertEqual(self.urls, [])

    def test_rfc_not_found(self) -> None:
        with self.assertRaises(SystemExit) as cm:
            self.run_main("rfc99999", pages={})
        self.assertIn("could not fetch", str(cm.exception))
        self.assertFalse(self.cache.exists())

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
            ],
        )

    def test_w3c_short_name(self) -> None:
        url = "https://www.w3.org/TR/teapot/"
        output = self.run_main("teapot", pages={url: RESPEC})
        self.assertEqual(output, "REC-teapot-20300102\n")
        self.assertFalse(self.cache.exists())

        with self.assertRaises(SystemExit) as cm:
            self.run_main("teapot", "1", pages={url: RESPEC})
        self.assertIn("use its version REC-teapot-20300102", str(cm.exception))

        with self.assertRaises(SystemExit) as cm:
            self.run_main("teapot", pages={url: "<p>Nothing here.</p>"})
        self.assertIn("no dated version found", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
