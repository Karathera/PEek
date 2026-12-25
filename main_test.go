package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"peek/internal/petest"
)

// ordinary is an unsigned program that should raise no warnings.
func ordinary() petest.Spec {
	return petest.Spec{EntryRVA: 0x1000, DLLFlags: 0x160,
		Sections: []petest.Section{{Name: ".text", Data: []byte{0xc3}, Flags: petest.Code}},
		Imports: []petest.Import{{DLL: "KERNEL32.dll", Names: []string{"ReadFile", "WriteFile", "CreateFileW",
			"CloseHandle", "ExitProcess", "GetLastError", "HeapAlloc", "HeapFree", "Sleep"}}}}
}

func writeFile(t *testing.T, name string, b []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func peek(args ...string) (code int, stdout, stderr string) {
	var out, errs bytes.Buffer
	code = run(args, &out, &errs)
	return code, out.String(), errs.String()
}

func wantAll(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("missing %q in:\n%s", p, text)
		}
	}
}

func TestOrdinaryFileExitsZeroWithoutClaimingSafety(t *testing.T) {
	b := petest.Build(ordinary())
	code, out, errs := peek(writeFile(t, "app.exe", b))
	if code != 0 || errs != "" {
		t.Fatalf("exit %d, stderr %q\n%s", code, errs, out)
	}
	sum := sha256.Sum256(b)
	wantAll(t, out, "app.exe", "64-bit GUI program", hex.EncodeToString(sum[:]), "Signature   NONE",
		"No red flags found. This does not mean the file is safe.")
}

func TestWarningsExitOneAndExplainThemselves(t *testing.T) {
	spec := ordinary()
	spec.Sections[0].Flags = petest.WriteExec
	code, out, _ := peek(writeFile(t, "app.exe", petest.Build(spec)))
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	wantAll(t, out, "WARN  Section .text can be changed while it runs", "Why:", "Harmless cause:", "Result: 1 warning. Review before running.")
}

func TestJSONOutputWithFlagAfterFile(t *testing.T) {
	code, out, _ := peek(writeFile(t, "app.exe", petest.Build(ordinary())), "--json")
	var got struct {
		SHA256    string
		Warnings  *int
		Signature struct{ Status string }
		Program   struct {
			Imports []struct {
				DLL       string
				Functions []string
			}
			Exports []string
		}
		Findings []struct{ ID, Level string }
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v in %s", err, out)
	}
	if code != 0 || len(got.SHA256) != 64 || got.Warnings == nil || *got.Warnings != 0 || got.Signature.Status != "unsigned" ||
		len(got.Program.Imports) != 1 || len(got.Program.Imports[0].Functions) != 9 || got.Program.Exports == nil || len(got.Findings) == 0 {
		t.Fatalf("exit %d, got %+v", code, got)
	}
}

func TestDetailsListsSectionsImportsAndExports(t *testing.T) {
	spec := ordinary()
	spec.Exports = []string{"DoThing"}
	path := writeFile(t, "app.exe", petest.Build(spec))
	if _, out, _ := peek(path); strings.Contains(out, "HeapAlloc") {
		t.Error("imports shown without --details")
	}
	_, out, _ := peek("--details", path)
	wantAll(t, out, ".text", "KERNEL32.dll", "HeapAlloc", "DoThing")
}

func TestShowsDownloadSourceWithoutPrivateParts(t *testing.T) {
	path := writeFile(t, "app.exe", petest.Build(ordinary()))
	mark := "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://user:pw@example.com/files/app.exe?token=secret#x\r\n"
	if err := os.WriteFile(path+":Zone.Identifier", []byte(mark), 0o600); err != nil {
		t.Skip("this drive does not store download sources: ", err)
	}
	_, out, _ := peek(path)
	wantAll(t, out, "From        https://example.com/files/app.exe\n")
	if strings.Contains(out, "secret") || strings.Contains(out, "user") && strings.Contains(out, "pw@") {
		t.Errorf("private parts shown:\n%s", out)
	}
}

func TestDisguisedFileNameIsEscaped(t *testing.T) {
	_, out, _ := peek(writeFile(t, "photo\u202egpj.exe", petest.Build(ordinary())))
	if strings.Contains(out, "\u202e") {
		t.Error("text-reversing character reached the terminal")
	}
	wantAll(t, out, `photo\u202egpj.exe`)
}

func TestProblemsExitTwo(t *testing.T) {
	msi := append([]byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"), make([]byte, 600)...)
	cases := map[string]struct {
		args []string
		want string
	}{
		"no file":      {nil, "Usage"},
		"two files":    {[]string{"a.exe", "b.exe"}, "Usage"},
		"unknown flag": {[]string{"--fix", "a.exe"}, "--fix"},
		"missing file": {[]string{filepath.Join(t.TempDir(), "gone.exe")}, "gone.exe"},
		"folder":       {[]string{t.TempDir()}, "not a file"},
		"text file":    {[]string{writeFile(t, "a.txt", []byte("hello"))}, "not a Windows program"},
		"msi":          {[]string{writeFile(t, "a.msi", msi)}, ".msi"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			code, out, errs := peek(c.args...)
			if code != 2 || out != "" || !strings.Contains(errs, c.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
			}
		})
	}
}
