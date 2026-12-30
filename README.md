# aiortc skills

[Agent Skills](https://agentskills.io) from the [aiortc](https://github.com/aiortc)
project, for coding agents which work on network protocols and WebRTC.

## Skills

### web-standards

Reads IETF RFCs and Internet-Drafts, and W3C specifications. Your agent can
quote the actual text of a section instead of relying on its memory or on the
summary of a web page.

Documents are downloaded once from their publisher and kept in
`~/.cache/web-standards/`. Python 3.10 or later is required, without any other package.

You can also run the script yourself:

```
python3 skills/web-standards/scripts/spec.py rfc9429 5.10
python3 skills/web-standards/scripts/spec.py webrtc
python3 skills/web-standards/scripts/spec.py REC-webrtc-20250313 --toc
python3 skills/web-standards/scripts/spec.py REC-webrtc-20250313 --find maxBitrate
```

### quic-interop-runner

Investigates the results of the
[QUIC interop runner](https://interop.seemann.io/quic): which tests fail for an
implementation, whether they always do, and why. Your agent can download the
logs of a test, read its qlogs and decrypt its packet captures.

Python 3.10 or later is required. Decrypting captures also requires
[uv](https://docs.astral.sh/uv/), which installs
[aioquic](https://github.com/aiortc/aioquic) in a separate environment.

You can also run the scripts yourself:

```
python3 skills/quic-interop-runner/scripts/interop.py history --implementation quic-go
python3 skills/quic-interop-runner/scripts/interop.py --help
uv run --script skills/quic-interop-runner/scripts/decrypt.py --help
```

## Installation

For Claude Code:

```
claude plugin marketplace add aiortc/skills
claude plugin install aiortc@aiortc
```

For [other agents](https://github.com/vercel-labs/skills):

```
npx skills add aiortc/skills
```

## Development

Install the tools used by continuous integration:

```
pip install -r requirements/lint.txt -r requirements/test.txt
```

Then run the same checks:

```
ruff check
ruff format --check
coverage run -m unittest discover -s tests
coverage report
```

## License

The skills are released under the [BSD license](LICENSE). The documents they
download are covered by the terms of the IETF Trust and the W3C.
