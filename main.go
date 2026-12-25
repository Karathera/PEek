// Command peek shows what is inside a Windows program without running it.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"peek/internal/findings"
	"peek/internal/pe"
	"peek/internal/trust"
)

const usage = `Usage: peek [--details] [--json] <file.exe or file.dll>

Shows what is inside a Windows program. Never runs, changes or uploads it.

  --details   also list every section, import and export
  --json      print everything as JSON

Exit codes: 0 no warnings, 1 warnings found, 2 could not check the file
`

const (
	exitClean    = 0
	exitWarnings = 1
	exitFailed   = 2
)

type report struct {
	File      string             `json:"file"`
	Size      int64              `json:"size"`
	SHA256    string             `json:"sha256"`
	Source    string             `json:"source,omitempty"`
	Signature trust.Result       `json:"signature"`
	Warnings  int                `json:"warnings"`
	Findings  []findings.Finding `json:"findings"`
	Program   *pe.File           `json:"program"`
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	var paths []string
	var asJSON, details bool
	for _, a := range args {
		switch {
		case a == "--json":
			asJSON = true
		case a == "--details":
			details = true
		case a == "--help" || a == "-h":
			fmt.Fprint(stdout, usage)
			return exitClean
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(stderr, "Unknown option %s\n\n%s", printable(a), usage)
			return exitFailed
		default:
			paths = append(paths, a)
		}
	}
	if len(paths) != 1 {
		fmt.Fprint(stderr, usage)
		return exitFailed
	}
	r, err := inspect(paths[0])
	if err != nil {
		fmt.Fprintf(stderr, "peek: %s\n", printable(err.Error()))
		return exitFailed
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(r)
	} else {
		var b bytes.Buffer
		writeText(&b, r, details)
		_, err = stdout.Write(b.Bytes())
	}
	if err != nil {
		fmt.Fprintf(stderr, "peek: %v\n", err)
		return exitFailed
	}
	if r.Warnings > 0 {
		return exitWarnings
	}
	return exitClean
}

func inspect(path string) (*report, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a file", path)
	}
	program, err := pe.Parse(f, st.Size())
	if err != nil {
		return nil, fmt.Errorf("%s: %w%s", path, err, hint(f, err))
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, st.Size())); err != nil {
		return nil, err
	}
	r := &report{File: path, Size: st.Size(), SHA256: hex.EncodeToString(h.Sum(nil)),
		Source: downloadSource(path), Signature: trust.Verify(f), Program: program}
	r.Findings = findings.Evaluate(program, r.Signature)
	for _, x := range r.Findings {
		if x.Level == findings.Warn {
			r.Warnings++
		}
	}
	return r, nil
}

// hint names common download types that peek does not read.
func hint(f *os.File, err error) string {
	if !errors.Is(err, pe.ErrNotPE) {
		return ""
	}
	b := make([]byte, 8)
	f.ReadAt(b, 0)
	switch {
	case bytes.HasPrefix(b, []byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")):
		return " (it looks like an .msi installer or old Office file, which peek cannot check)"
	case bytes.HasPrefix(b, []byte("PK\x03\x04")):
		return " (it looks like a .zip or similar archive; extract it and check the programs inside)"
	}
	return ""
}

// downloadSource reads the address that browsers record on downloaded files.
// It drops logins and query strings, which can hold private tokens.
func downloadSource(path string) string {
	f, err := os.Open(path + ":Zone.Identifier")
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64*1024))
	if err != nil {
		return ""
	}
	source := ""
	for line := range strings.Lines(string(b)) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch key {
		case "ZoneId":
			if source == "" && (value == "3" || value == "4") {
				source = "the internet (no address recorded)"
			}
		case "HostUrl":
			u, err := url.Parse(strings.TrimPrefix(value, "blob:"))
			if err == nil && u.Host != "" {
				source = u.Scheme + "://" + u.Host + u.EscapedPath()
			}
		}
	}
	return source
}

func writeText(w io.Writer, r *report, details bool) {
	field := func(name, value string) { fmt.Fprintf(w, "%-11s %s\n", name, printable(value)) }
	field("File", fmt.Sprintf("%s, %s, %s", filepath.Base(r.File), findings.Size(r.Size), kind(r.Program)))
	field("SHA-256", r.SHA256)
	if r.Source != "" {
		field("From", r.Source)
	}
	field("Signature", signatureText(r.Signature))
	if g := r.Program.Go; g != nil {
		field("Built with", strings.TrimSpace(g.Version+" "+g.Path))
	}
	fmt.Fprintln(w)
	for _, x := range r.Findings {
		fmt.Fprintf(w, "%s  %s\n", x.Level, printable(x.Title))
		paragraph(w, "Why:", x.Why)
		paragraph(w, "Harmless cause:", x.Harmless)
		fmt.Fprintln(w)
	}
	if details {
		writeDetails(w, r.Program)
	}
	switch r.Warnings {
	case 0:
		fmt.Fprintln(w, "Result: No red flags found. This does not mean the file is safe.")
	case 1:
		fmt.Fprintln(w, "Result: 1 warning. Review before running.")
	default:
		fmt.Fprintf(w, "Result: %d warnings. Review before running.\n", r.Warnings)
	}
}

func writeDetails(w io.Writer, f *pe.File) {
	fmt.Fprintf(w, "Sections (%d)\n", len(f.Sections))
	for _, s := range f.Sections {
		access := "read"
		if s.Writable() {
			access += ", write"
		}
		if s.Executable() {
			access += ", run"
		}
		fmt.Fprintf(w, "  %-16s %10s  entropy %.2f  %s\n", printable(s.Name), findings.Size(int64(s.RawSize)), s.Entropy, access)
	}
	fmt.Fprintf(w, "\nImports (%d DLLs)\n", len(f.Imports))
	for _, im := range f.Imports {
		delayed := ""
		if im.Delayed {
			delayed = " (loaded when first used)"
		}
		fmt.Fprintf(w, "  %s%s\n", printable(im.DLL), delayed)
		for _, fn := range im.Functions {
			fmt.Fprintf(w, "    %s\n", printable(fn))
		}
	}
	fmt.Fprintf(w, "\nExports (%d)\n", len(f.Exports))
	for _, e := range f.Exports {
		fmt.Fprintf(w, "  %s\n", printable(e))
	}
	fmt.Fprintln(w)
}

func signatureText(s trust.Result) string {
	signer := s.Signer
	if signer == "" {
		signer = "unknown signer"
	}
	switch s.Status {
	case trust.Valid:
		if s.Catalog {
			return "Valid, " + signer + " (through a Windows catalog)"
		}
		return "Valid, " + signer
	case trust.Unsigned:
		return "NONE"
	case trust.Tampered, trust.Untrusted:
		return fmt.Sprintf("NOT VALID, claims to be %s: %s", signer, s.Detail)
	}
	return "COULD NOT CHECK: " + s.Detail
}

func kind(f *pe.File) string {
	bits := "32-bit"
	if f.Is64 {
		bits = "64-bit"
	}
	if f.Machine == 0xaa64 {
		bits += " ARM"
	}
	switch {
	case f.IsDLL:
		return bits + " DLL"
	case f.Subsystem == 1:
		return bits + " driver or system program"
	case f.Subsystem == 2:
		return bits + " GUI program"
	case f.Subsystem == 16:
		return bits + " Windows boot program"
	case f.Subsystem == 3:
		return bits + " console program"
	}
	return bits + " program"
}

func paragraph(w io.Writer, label, text string) {
	const width = 72
	fmt.Fprintf(w, "      %-15s", label)
	col := 0
	for _, word := range strings.Fields(text) {
		if col+len(word)+1 > width {
			fmt.Fprintf(w, "\n%21s", "")
			col = 0
		}
		fmt.Fprint(w, " ", word)
		col += len(word) + 1
	}
	fmt.Fprintln(w)
}

// printable escapes control and invisible characters, including the ones that
// reverse text to disguise a file name such as "photo[reversed]gpj.exe".
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}
