package findings

import (
	"strings"
	"testing"

	"peek/internal/pe"
	"peek/internal/trust"
)

const (
	code     = 0x60000020
	data     = 0xC0000040
	readOnly = 0x40000040
	hardened = 0x4160 // ASLR, high-entropy ASLR, DEP, CFG
)

var signed = trust.Result{Status: trust.Valid, Signer: "Example Ltd"}

// normal is an ordinary program that should raise nothing.
func normal() *pe.File {
	return &pe.File{Is64: true, Subsystem: 2, DLLFlags: hardened, EntryPoint: 0x1000,
		Sections: []pe.Section{
			{Name: ".text", VirtualAddress: 0x1000, VirtualSize: 0x5000, RawOffset: 0x400, RawSize: 0x5000, Flags: code, Entropy: 6.3},
			{Name: ".data", VirtualAddress: 0x6000, VirtualSize: 0x9000, RawOffset: 0x5400, RawSize: 0x1000, Flags: data, Entropy: 3},
		},
		Imports: []pe.Import{{DLL: "KERNEL32.dll", Functions: []string{"ReadFile", "WriteFile", "CreateFileW",
			"CloseHandle", "ExitProcess", "GetProcAddress", "LoadLibraryW", "GetLastError", "HeapAlloc", "HeapFree"}}}}
}

func addImports(f *pe.File, names ...string) {
	f.Imports = append(f.Imports, pe.Import{DLL: "x.dll", Functions: names})
}

func level(fs []Finding, id string) Level {
	for _, f := range fs {
		if f.ID == id {
			return f.Level
		}
	}
	return ""
}

func TestNormalSignedProgramHasNoFindings(t *testing.T) {
	if got := Evaluate(normal(), signed); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestFindings(t *testing.T) {
	cases := []struct {
		name string
		edit func(*pe.File)
		sig  trust.Result
		id   string
		want Level
	}{
		{"writes into and starts code in another process", func(f *pe.File) { addImports(f, "WriteProcessMemory", "CreateRemoteThread") }, signed, "process-injection", Warn},
		{"only writes to another process", func(f *pe.File) { addImports(f, "WriteProcessMemory") }, signed, "process-injection", ""},
		{"only sets thread context, as Go does", func(f *pe.File) { addImports(f, "SetThreadContext") }, signed, "process-injection", ""},
		{"packed code", func(f *pe.File) { f.Sections[0].Entropy = 7.9 }, signed, "high-entropy-code", Warn},
		{"unknown packed section", func(f *pe.File) {
			f.Sections = append(f.Sections, pe.Section{Name: ".xyz1", RawOffset: 1, RawSize: 9000, Flags: data, Entropy: 7.94})
		}, signed, "high-entropy-code", Warn},
		{"compressed icons", func(f *pe.File) {
			f.Sections = append(f.Sections, pe.Section{Name: ".rsrc", RawOffset: 1, RawSize: 9000, Flags: readOnly, Entropy: 7.9})
		}, signed, "high-entropy-data", Info},
		{"compressed debug data", func(f *pe.File) {
			f.Sections = append(f.Sections, pe.Section{Name: ".zdebug_info", RawOffset: 1, RawSize: 9000, Flags: readOnly, Entropy: 7.99})
		}, signed, "high-entropy-data", Info},
		{"executable section posing as resources", func(f *pe.File) {
			f.Sections = append(f.Sections, pe.Section{Name: ".rsrc", RawOffset: 1, RawSize: 9000, Flags: code, Entropy: 7.9})
		}, signed, "high-entropy-code", Warn},
		{"writable code", func(f *pe.File) { f.Sections[0].Flags = 0xE0000020 }, signed, "writable-code", Warn},
		{"writable code in a Go program", func(f *pe.File) {
			f.Go = &pe.GoInfo{Version: "go1.27"}
			f.Sections[0].Flags = 0xE0000020
		}, signed, "writable-code", Warn},
		{"code section with no code in the file", func(f *pe.File) { f.Sections[0].RawSize = 0 }, signed, "empty-code", Warn},
		{"starts outside its code", func(f *pe.File) { f.EntryPoint = 0x6000 }, signed, "odd-entry-point", Warn},
		{"DLL with no entry point", func(f *pe.File) { f.IsDLL, f.EntryPoint = true, 0 }, signed, "odd-entry-point", ""},
		{"hides its imports", func(f *pe.File) { f.Imports[0].Functions = []string{"LoadLibraryA", "GetProcAddress"} }, signed, "hidden-imports", Warn},
		{"boot program with no imports", func(f *pe.File) { f.Subsystem, f.Imports = 16, nil }, signed, "hidden-imports", ""},
		{".NET program", func(f *pe.File) {
			f.IsDotNet = true
			f.Imports = []pe.Import{{DLL: "mscoree.dll", Functions: []string{"_CorExeMain"}}}
		}, signed, "hidden-imports", ""},
		{"damaged tables", func(f *pe.File) { f.Anomalies = []string{"the import table points outside the file"} }, signed, "malformed", Warn},
		{"appended data", func(f *pe.File) { f.OverlaySize = 5000 }, signed, "appended-data", Info},
		{"watches input", func(f *pe.File) { addImports(f, "SetWindowsHookExW") }, signed, "input-monitoring", Info},
		{"downloads", func(f *pe.File) { addImports(f, "URLDownloadToFileW") }, signed, "downloads-files", Info},
		{"installs a service", func(f *pe.File) { addImports(f, "CreateServiceW") }, signed, "installs-service", Info},
		{"no memory protections", func(f *pe.File) { f.DLLFlags = 0 }, signed, "missing-protections", Info},
		{"Go program", func(f *pe.File) { f.Go = &pe.GoInfo{Version: "go1.27"} }, signed, "go-program", Info},
		{"unsigned", func(*pe.File) {}, trust.Result{Status: trust.Unsigned}, "unsigned", Info},
		{"changed after signing", func(*pe.File) {}, trust.Result{Status: trust.Tampered}, "signature-tampered", Warn},
		{"untrusted signer", func(*pe.File) {}, trust.Result{Status: trust.Untrusted}, "signature-untrusted", Warn},
		{"signature not checked", func(*pe.File) {}, trust.Result{Status: trust.Unknown}, "signature-unknown", Warn},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := normal()
			c.edit(f)
			got := Evaluate(f, c.sig)
			if l := level(got, c.id); l != c.want {
				t.Errorf("%s: got level %q, want %q in %+v", c.id, l, c.want, got)
			}
			seenInfo := false
			for _, g := range got {
				if g.Title == "" || g.Why == "" || g.Harmless == "" {
					t.Errorf("incomplete finding %+v", g)
				}
				if g.Level == Warn && seenInfo {
					t.Error("warnings must come first")
				}
				seenInfo = seenInfo || g.Level == Info
			}
		})
	}
}

func TestCompressedDataSectionsShareOneFinding(t *testing.T) {
	f := normal()
	for _, name := range []string{".zdebug_line", ".zdebug_info", ".rsrc"} {
		f.Sections = append(f.Sections, pe.Section{Name: name, RawOffset: 1, RawSize: 9000, Flags: readOnly, Entropy: 7.9})
	}
	got := Evaluate(f, signed)
	if len(got) != 1 || !strings.Contains(got[0].Title, ".zdebug_line, .zdebug_info, .rsrc") {
		t.Fatalf("got %+v", got)
	}
}
