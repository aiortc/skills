#!/usr/bin/env python3
"""
Fetch IETF and W3C specifications into a local cache and print them.

  spec.py rfc9429          print the path of the cached text
  spec.py rfc9429 --toc    list the section headings
  spec.py rfc9429 5.10     print section 5.10, including its subsections
  spec.py rfc9429 --find "a=group"
                           list the sections which contain the text
  spec.py webrtc           print the name of the latest W3C version,
                           e.g. REC-webrtc-20250313, to use as above

RFCs, versioned drafts and dated W3C versions never change once published,
so cached copies never expire. They are kept in $XDG_CACHE_HOME/web-standards,
or ~/.cache/web-standards if it is not set.
"""

import argparse
import bisect
import os
import re
import sys
import tempfile
import textwrap
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

CACHE_DIR = (
    Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "web-standards"
)
USER_AGENT = "web-standards-skill/1.0"

# A heading starts at column 0, e.g. "5.10.  Applying a Remote Description",
# "Appendix A.  Examples" or "A.1.  Simple Example".
HEADING = re.compile(r"^(?:Appendix )?((?:\d+|[A-Z])(?:\.\d+)*)\.?\s{1,3}\S")
# The headings without a number which close a document. Other text can start at
# column 0 too, such as ASN.1 modules and wide figures.
CLOSING_HEADING = re.compile(
    r"^(?:Acknowledge?ments?|(?:Author|Editor)(?:'s|s'|s) Address(?:es)?"
    r"|Contributors|Full Copyright Statement|Index|Intellectual Property"
    r"|(?:Normative |Informative )?References)\s*$"
)
# An entry of the table of contents, which starts at column 0 in some RFCs,
# e.g. "15. STUN Attributes ........31".
CONTENTS_ENTRY = re.compile(r"(?:\s?\.){3,}\s*\d+\s*$")
PAGE_FOOTER = re.compile(r"\[Page \d+\]\s*$")
PAGE_HEADER = re.compile(r"^(RFC \d+|Internet-Draft)\s{2,}.*\s{2,}\S+ \d{4}\s*$")

W3C_VERSION = re.compile(r"([A-Za-z]+)-([\w.-]+)-((?:19|20)\d\d)(\d{4})", re.ASCII)
W3C_THIS_VERSION = re.compile(
    rb"This version.{0,300}?https?://www\.w3\.org/TR/\d{4}/([\w.-]+-\d{8})", re.DOTALL
)


class W3CConverter(HTMLParser):
    """
    Convert a W3C specification, built by ReSpec or Bikeshed, to plain text.

    Only numbered headings start at column 0, as in an RFC. Text which a
    proposed amendment deletes is shown as {-old-}, what it inserts as {+new+}.
    """

    HEADINGS = frozenset({"h1", "h2", "h3", "h4", "h5", "h6"})
    LISTS = frozenset({"dl", "ol", "ul"})
    # fmt: off
    BLOCKS = HEADINGS | LISTS | {
        "address", "aside", "blockquote", "body", "caption", "dd", "details",
        "div", "dt", "figcaption", "figure", "footer", "header", "hr", "li",
        "main", "nav", "p", "pre", "section", "summary", "table", "tbody",
        "tfoot", "thead", "tr",
    }
    # fmt: on
    # Scripts, amendment selectors and pop-ups are not part of the text.
    SKIPPED_TAGS = frozenset({"dialog", "fieldset", "script", "style", "title"})
    SKIPPED_CLASSES = frozenset({"dfn-panel", "idlHeader"})
    # A change mark or cell separator stays with the text which follows it.
    OPEN = re.compile(r"(?:^|\||\{[-+])\s*$")
    # Nothing but these in the buffer means that no text was seen yet.
    MARKS = re.compile(r"(?:\s|\{[-+]|\|)*")
    EMPTY_CHANGE = re.compile(r"\{\+\s*\+\}|\{-\s*-\}")

    def __init__(self) -> None:
        super().__init__()
        self.output: list[str] = []
        self.buffer = ""
        self.ended = False
        self.heading = False
        self.indent = 0
        self.lists: list[list] = []  # [tag, number of items]
        self.marker = ""
        self.numbered = False
        self.shift = 0
        self.preformatted = False
        self.skipped: list = []  # [tag, depth] of the element being skipped

    def flush(self) -> None:
        text = self.EMPTY_CHANGE.sub("", self.buffer)
        if text.strip():
            if self.preformatted:
                lines = text.expandtabs().strip("\n").rstrip().splitlines()
                # The markup before the first line can add spaces to it.
                rest = [len(x) - len(x.lstrip()) for x in lines[1:] if x.strip()]
                if rest:
                    extra = len(lines[0]) - len(lines[0].lstrip()) - min(rest)
                    lines[0] = lines[0][max(0, extra) :]
                body = textwrap.indent(
                    textwrap.dedent("\n".join(lines)), " " * self.indent
                )
            elif self.numbered and not text.lstrip().startswith("{-"):
                # Put the number of an inserted section before the mark.
                body = re.sub(r"^\{\+ ?(\S+) ", r"\1 {+", " ".join(text.split()))
            else:
                prefix = " " * self.indent
                first = prefix
                if self.marker:
                    first = prefix[: -len(self.marker)] + self.marker
                body = textwrap.fill(
                    " ".join(text.split()),
                    width=max(80, self.indent + 40),
                    initial_indent=first,
                    subsequent_indent=prefix,
                    break_long_words=False,
                    break_on_hyphens=False,
                )
            self.output.append(body)
            self.marker = ""
        self.buffer = ""
        self.ended = False
        self.numbered = False
        self.preformatted = False

    def handle_starttag(self, tag: str, attrs: list) -> None:
        attributes = dict(attrs)
        classes = set((attributes.get("class") or "").split())
        if self.skipped:
            if tag == self.skipped[0]:
                self.skipped[1] += 1
            return
        if (
            tag in self.SKIPPED_TAGS
            or classes & self.SKIPPED_CLASSES
            or attributes.get("id") == "toc"
        ):
            self.skipped = [tag, 1]
            return

        if tag in self.BLOCKS:
            if not self.OPEN.search(self.buffer):
                self.flush()
            self.ended = False
            self.heading = tag in self.HEADINGS
        if tag in self.LISTS:
            self.lists.append([tag, 0])
            self.shift = 0
        elif tag == "li":
            self.marker = "* "
            if self.lists and self.lists[-1][0] == "ol":
                self.lists[-1][1] += 1
                self.marker = f"{self.lists[-1][1]}. "
        elif tag in ("dt", "dd"):
            self.shift = -4 if tag == "dt" else 0
        elif tag == "pre":
            self.preformatted = True
        elif tag in ("td", "th"):
            if not self.MARKS.fullmatch(self.buffer):
                self.buffer += " | "
                self.ended = False
        elif tag in ("del", "ins"):
            if self.ended:
                self.flush()
            self.buffer += "{-" if tag == "del" else "{+"
        elif tag == "br":
            self.buffer += "\n"
        elif tag == "sup":
            self.buffer += "^"
        elif "secno" in classes and self.heading:
            self.numbered = True

    def handle_endtag(self, tag: str) -> None:
        if self.skipped:
            if tag == self.skipped[0]:
                self.skipped[1] -= 1
                if not self.skipped[1]:
                    self.skipped = []
            return

        if tag in self.BLOCKS:
            # Flush on the next text, as the end of a change may come first.
            self.ended = True
        if tag in self.LISTS and self.lists:
            self.lists.pop()
            self.shift = 0
        elif tag in ("del", "ins"):
            self.buffer += "-}" if tag == "del" else "+}"

    def handle_data(self, data: str) -> None:
        if self.skipped or (self.ended and not data.strip()):
            return
        if self.ended:
            self.flush()
        if data.strip() and self.MARKS.fullmatch(self.buffer):
            self.indent = 3 + 4 * len(self.lists) + self.shift
        self.buffer += data

    def convert(self, html: str) -> str:
        self.feed(html)
        self.close()
        self.flush()
        return "\n\n".join(self.output) + "\n"


def latest_w3c_version(name: str) -> str:
    """
    Return the dated name of the latest version, reading only the page's header.
    """
    url = f"https://www.w3.org/TR/{name}/"
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    data = b""
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            while chunk := response.read(65536):
                data += chunk
                if match := W3C_THIS_VERSION.search(data):
                    return match.group(1).decode()
    except OSError as exc:
        sys.exit(f"spec: could not fetch {url}: {exc}")
    sys.exit(f"spec: no dated version found in {url}")


def normalize(name: str) -> str:
    name = name.replace(" ", "")
    if re.match(r"rfc\d|draft-", name, re.IGNORECASE):
        return name.lower()
    if match := W3C_VERSION.fullmatch(name):
        return match.group(1).upper() + name[match.end(1) :]
    return name


def source_url(name: str) -> str:
    if re.fullmatch(r"rfc\d+", name):
        return f"https://www.rfc-editor.org/rfc/{name}.txt"
    if re.fullmatch(r"draft-[a-z0-9-]+-\d\d", name):
        return f"https://www.ietf.org/archive/id/{name}.txt"
    if match := W3C_VERSION.fullmatch(name):
        return f"https://www.w3.org/TR/{match.group(3)}/{name}/"
    sys.exit(
        f"spec: unsupported name {name!r}, expected e.g. rfc9429, a versioned "
        "draft such as draft-ietf-quic-qlog-main-schema-09 or a dated W3C "
        "version such as REC-webrtc-20250313"
    )


def fetch(name: str) -> Path:
    path = CACHE_DIR / f"{name}.txt"
    if path.exists():
        return path

    url = source_url(name)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            data = response.read()
    except OSError as exc:
        sys.exit(f"spec: could not fetch {url}: {exc}")
    if W3C_VERSION.fullmatch(name):
        html = data.decode("utf-8", errors="replace")
        data = W3CConverter().convert(html).encode()

    # Write atomically so an interrupted download never leaves a partial copy.
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=CACHE_DIR, prefix=f".{name}.")
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    return path


def continues(previous: str, line: str) -> bool:
    """
    Return whether a line looks like the rest of the previous line's sentence.
    """
    return (
        re.match(r"\s*[a-z]\S", line) is not None
        and re.search(r"[.:;]\s*$", previous) is None
        and re.match(r"\s*", line).group() == re.match(r"\s*", previous).group()
    )


def read_lines(path: Path) -> list[str]:
    """
    Return the lines of a document, without its page breaks.
    """
    text = path.read_text(encoding="utf-8", errors="replace")
    lines: list[str] = []
    page_break = False
    for line in text.replace("\f", "").splitlines():
        if PAGE_FOOTER.search(line) or PAGE_HEADER.match(line):
            page_break = True
            continue
        if page_break:
            if not line.strip():
                continue
            while lines and not lines[-1].strip():
                lines.pop()
            if lines and not continues(lines[-1], line):
                lines.append("")
            page_break = False
        lines.append(line)
    return lines


def headings(lines: list[str]) -> list[tuple[int, str]]:
    found = []
    for index, line in enumerate(lines):
        match = HEADING.match(line)
        if match and not CONTENTS_ENTRY.search(line):
            found.append((index, match.group(1)))
    return found


def sections(lines: list[str]) -> dict[str, tuple[int, int]]:
    """
    Return the first and past-the-end line of each section, by number.

    A section includes its subsections. If a number is used twice, as in an
    amended W3C specification, the first section with that number is kept.
    """
    found = headings(lines)
    result: dict[str, tuple[int, int]] = {}
    for position, (start, number) in enumerate(found):
        end = len(lines)
        for index, other in found[position + 1 :]:
            if not other.startswith(number + "."):
                end = index
                break
        for index in range(start + 1, end):
            if CLOSING_HEADING.match(lines[index]):
                end = index
                break
        result.setdefault(number, (start, end))
    return result


def section(lines: list[str], number: str) -> str:
    if number not in (found := sections(lines)):
        sys.exit(f"spec: no section {number} found, try --toc")
    start, end = found[number]
    return "\n".join(lines[start:end]).strip("\n")


def paragraphs(lines: list[str]):
    """
    Yield the indexes of the lines of each paragraph, leaving out the entries
    of the table of contents.
    """
    paragraph: list[int] = []
    for index, line in enumerate(lines):
        if line.strip() and not CONTENTS_ENTRY.search(line):
            paragraph.append(index)
        elif paragraph:
            yield paragraph
            paragraph = []
    if paragraph:
        yield paragraph


def find(lines: list[str], text: str) -> list[tuple[str, list[str]]]:
    """
    Return the heading of each section containing the text, with the lines
    where it is found.

    The text is matched ignoring case and the line breaks within a paragraph.
    Text which is in no numbered section, such as the abstract or the authors'
    addresses, comes under "(front matter)" or the heading which closes it.
    """
    words = text.split()
    if not words:
        sys.exit("spec: nothing to find")
    pattern = re.compile(r"\s+".join(map(re.escape, words)), re.IGNORECASE)

    matched: set[int] = set()
    for paragraph in paragraphs(lines):
        # A line ending with a hyphen breaks a compound such as "self-heating".
        joined = ""
        starts = []
        for index in paragraph:
            if joined and not re.search(r"[A-Za-z]-$", joined):
                joined += " "
            starts.append(len(joined))
            joined += lines[index].strip()
        for match in pattern.finditer(joined):
            first = bisect.bisect_right(starts, match.start()) - 1
            last = bisect.bisect_right(starts, match.end() - 1) - 1
            matched.update(paragraph[first : last + 1])

    spans = sorted(sections(lines).values())
    closing = [i for i, line in enumerate(lines) if CLOSING_HEADING.match(line)]
    groups: list[tuple[str, list[str]]] = []
    for index in sorted(matched):
        # The innermost section is the last one to start.
        inside = [start for start, end in spans if start <= index < end]
        before = [i for i in closing if i <= index]
        if inside:
            heading = inside[-1]
        elif before:
            heading = before[-1]
        else:
            heading = None
        label = "(front matter)" if heading is None else lines[heading].rstrip()
        if not groups or groups[-1][0] != label:
            groups.append((label, []))
        if index != heading:
            groups[-1][1].append(lines[index].rstrip())
    if not groups:
        sys.exit(f"spec: {text!r} not found")
    return groups


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("name", help="e.g. rfc9429, draft-ietf-...-09, webrtc")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("section", nargs="?", help="e.g. 5.10 or A.1")
    group.add_argument("--toc", action="store_true", help="list section headings")
    group.add_argument(
        "--find", metavar="TEXT", help="list the sections which contain the text"
    )
    args = parser.parse_args()

    name = normalize(args.name)
    if re.fullmatch(r"(?!rfc\d|draft-|.+-\d{8}$)[\w.-]+", name):
        latest = latest_w3c_version(name)
        if args.toc or args.section or args.find is not None:
            sys.exit(f"spec: {name} changes over time, use its version {latest}")
        print(latest)
        return
    path = fetch(name)

    if args.toc:
        lines = read_lines(path)
        for index, _ in headings(lines):
            print(lines[index])
    elif args.find is not None:
        groups = find(read_lines(path), args.find)
        print("\n\n".join("\n".join([label, *found]) for label, found in groups))
    elif args.section:
        number = re.sub(r"^appendix\s+", "", args.section, flags=re.IGNORECASE)
        print(section(read_lines(path), number.rstrip(".").upper()))
    else:
        print(path)


if __name__ == "__main__":
    try:
        main()
        sys.stdout.flush()
    except BrokenPipeError:
        # The reader, such as "head", has all it wants.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
