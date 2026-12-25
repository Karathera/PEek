# PEek

Shows what is inside a Windows `.exe` or `.dll` without running it.

    peek setup.exe             summary and findings
    peek --details setup.exe   also every section, import and export
    peek --json setup.exe      everything as JSON

Exit codes: `0` no warnings, `1` warnings found, `2` could not check the file.

## Build and test

    go build -o peek.exe .
    go test ./...
    go test ./internal/pe -fuzz FuzzParse -fuzztime 30s

There are no third-party packages. Tests also read a few files from your
Windows folder and never change them.

## What it cannot tell you

- **It never says a file is safe.** It reads a file without running it, so it
  cannot see what a program downloads or unpacks later.
- `.msi`, `.zip` and script files are not supported.
- Signature checks are offline, so it will not know if a certificate was revoked.
- "Built with" and the download source are only notes left in or on the file,
  and both can be faked.

## Layout

- `internal/pe`: reads the file format, with every read bounds-checked
- `internal/trust`: asks Windows to verify the signature
- `internal/findings`: the rules, their thresholds and their wording
- `internal/petest`: builds small fake programs for the tests

## License

[MIT](LICENSE)
