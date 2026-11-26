# secscan

Scans a folder for credentials committed by accident, such as cloud keys, API tokens and private keys. Use it before a commit or in CI.

[![npm](https://img.shields.io/npm/v/@v0idd0/secscan?color=00f6d0&labelColor=050914)](https://www.npmjs.com/package/@v0idd0/secscan)
[![test](https://github.com/voidd0/secscan/actions/workflows/test.yml/badge.svg)](https://github.com/voidd0/secscan/actions/workflows/test.yml)
[![license](https://img.shields.io/badge/license-MIT-00f6d0?labelColor=050914)](LICENSE)

## Install

```bash
npm install -g @v0idd0/secscan
```

Or run it once without installing: `npx @v0idd0/secscan --help`. Needs Node.js 18 or newer. No dependencies.

## Example

Scan a small project that holds AWS's documented example key ID (not a real credential). Output from a real run on 2026-11-26. The tool prints absolute paths; here the temporary folder prefix is shortened to `demo/`:

```console
$ secscan demo
[critical]  aws_access_key         AKIA...(12 chars)...MPLE
            demo/src/config.js:1:19

1 finding (1 critical)
$ echo $?
1
```

After the line was removed, the same scan finds nothing and exits with 0:

```console
$ secscan demo
no secrets found.
$ echo $?
0
```

## Usage

```text
secscan: find credentials committed by accident

Usage:
  secscan [path]            scan a path (default: current directory)
  secscan --json [path]     print findings as JSON
  secscan --no-redact [p]   show full secret values (for one-off triage only)
  secscan --list-patterns   list every detector
  secscan -V, --version     print the version
  secscan -h, --help        show this help

Exit code:
  0  no findings
  1  findings present
  2  bad arguments or read error

Docs and issues: https://github.com/voidd0/secscan
```

## Notes

Values are redacted by default: only the first and last four characters and the length are shown. The exit code is 1 when anything is found, so the command can fail a CI job or a pre-commit hook. Detectors favour few false alarms, so an unusual custom key format can be missed. Run `secscan --list-patterns` to see what it looks for.

## License

MIT, see [LICENSE](LICENSE).

---

Made by [vøiddo](https://voiddo.com/?src=gh). More command line tools: [voiddo.com/packages](https://voiddo.com/packages/?src=gh).
We also run data scrapers for job boards, shops and ad libraries: [voiddo.com/scrapers](https://voiddo.com/scrapers/?src=gh).
