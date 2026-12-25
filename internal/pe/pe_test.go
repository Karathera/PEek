package pe

import (
	"bytes"
	stdpe "debug/pe"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"peek/internal/petest"
)

func parse(t *testing.T, b []byte) *File {
	t.Helper()
	f, err := Parse(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return f
}

func TestRejectsFilesThatAreNotPE(t *testing.T) {
	badSig := petest.Build(petest.Spec{})
	copy(badSig[petest.PEOffset:], "NE")
	farHeader := petest.Build(petest.Spec{})
	binary.LittleEndian.PutUint32(farHeader[0x3c:], 0xfffffff0)
	for name, b := range map[string][]byte{
		"empty": nil, "text": bytes.Repeat([]byte("hello "), 50),
		"dos only":      append([]byte("MZ"), make([]byte, 62)...),
		"bad signature": badSig, "header past end": farHeader,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(bytes.NewReader(b), int64(len(b))); !errors.Is(err, ErrNotPE) {
				t.Fatalf("got %v, want ErrNotPE", err)
			}
		})
	}
}

func TestReadsHeaders(t *testing.T) {
	f := parse(t, petest.Build(petest.Spec{EntryRVA: 0x1010, DLLFlags: 0x160, DLL: true,
		Sections: []petest.Section{{Name: ".text", Data: []byte{1}, Flags: petest.Code}}}))
	if !f.Is64 || !f.IsDLL || f.Machine != 0x8664 || f.EntryPoint != 0x1010 || f.DLLFlags != 0x160 || f.Subsystem != 2 {
		t.Fatalf("wrong 64-bit headers: %+v", f)
	}
	f = parse(t, petest.Build(petest.Spec{Bits32: true}))
	if f.Is64 || f.IsDLL || f.Machine != 0x14c {
		t.Fatalf("wrong 32-bit headers: %+v", f)
	}
}

func TestMeasuresSectionEntropy(t *testing.T) {
	random := make([]byte, 64*1024)
	rand.New(rand.NewSource(1)).Read(random)
	f := parse(t, petest.Build(petest.Spec{Sections: []petest.Section{
		{Name: ".text", Data: make([]byte, 4096), Flags: petest.Code},
		{Name: ".packed", Data: random, Flags: petest.Code},
	}}))
	if len(f.Sections) != 2 || f.Sections[0].Name != ".text" || f.Sections[1].RawSize != 64*1024 {
		t.Fatalf("wrong sections: %+v", f.Sections)
	}
	if f.Sections[0].Entropy != 0 || f.Sections[1].Entropy < 7.9 {
		t.Fatalf("wrong entropy: %v %v", f.Sections[0].Entropy, f.Sections[1].Entropy)
	}
}

func TestReadsImportsByNameAndOrdinal(t *testing.T) {
	for _, bits32 := range []bool{false, true} {
		f := parse(t, petest.Build(petest.Spec{Bits32: bits32, Imports: []petest.Import{
			{DLL: "KERNEL32.dll", Names: []string{"ReadFile", "ExitProcess"}},
			{DLL: "WS2_32.dll", Ordinals: []uint16{115}},
		}}))
		if len(f.Imports) != 2 {
			t.Fatalf("bits32=%v: got %+v", bits32, f.Imports)
		}
		if f.Imports[0].DLL != "KERNEL32.dll" || !slices.Equal(f.Imports[0].Functions, []string{"ReadFile", "ExitProcess"}) {
			t.Errorf("bits32=%v: got %+v", bits32, f.Imports[0])
		}
		if !slices.Equal(f.Imports[1].Functions, []string{"#115"}) {
			t.Errorf("bits32=%v: got %+v", bits32, f.Imports[1])
		}
	}
}

func TestReadsExports(t *testing.T) {
	f := parse(t, petest.Build(petest.Spec{DLL: true, Exports: []string{"Alpha", "Beta"}}))
	if !slices.Equal(f.Exports, []string{"Alpha", "Beta"}) {
		t.Fatalf("got %v", f.Exports)
	}
}

func TestFindsDataAppendedAfterTheProgram(t *testing.T) {
	spec := petest.Spec{Sections: []petest.Section{{Name: ".text", Data: []byte{1}, Flags: petest.Code}}}
	clean := petest.Build(spec)
	if f := parse(t, clean); f.OverlaySize != 0 {
		t.Fatalf("clean file has overlay %d", f.OverlaySize)
	}
	spec.Overlay = make([]byte, 1000)
	if f := parse(t, petest.Build(spec)); f.OverlaySize != 1000 || f.OverlayOffset != int64(len(clean)) {
		t.Fatalf("got offset %d size %d", f.OverlayOffset, f.OverlaySize)
	}
}

func TestReportsSectionPastEndOfFile(t *testing.T) {
	b := petest.Build(petest.Spec{Sections: []petest.Section{{Name: ".text", Data: make([]byte, 4096), Flags: petest.Code}}})
	f := parse(t, b[:len(b)-1024])
	if len(f.Anomalies) == 0 || !strings.Contains(f.Anomalies[0], ".text") {
		t.Fatalf("got %q", f.Anomalies)
	}
}

func TestEscapesControlCharactersInNames(t *testing.T) {
	f := parse(t, petest.Build(petest.Spec{
		Sections: []petest.Section{{Name: "\x1b[2J", Data: []byte{1}, Flags: petest.Code}},
		Imports:  []petest.Import{{DLL: "a\x1b]0;x\x07.dll", Names: []string{"f\r\n"}}},
	}))
	all := f.Sections[0].Name + f.Imports[0].DLL + f.Imports[0].Functions[0]
	if strings.ContainsAny(all, "\x1b\x07\r\n") || !strings.Contains(all, `\x1b`) {
		t.Fatalf("not escaped: %q", all)
	}
}

type countingReader struct {
	io.ReaderAt
	n int64
}

func (c *countingReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.ReaderAt.ReadAt(p, off)
	c.n += int64(n)
	return n, err
}

func TestOverlappingSectionsDoNotMultiplyWork(t *testing.T) {
	secs := make([]petest.Section, 12)
	for i := range secs {
		secs[i] = petest.Section{Name: ".a", Data: []byte{1}, Flags: petest.Code}
	}
	b := append(petest.Build(petest.Spec{Sections: secs}), make([]byte, 1<<20)...)
	table := petest.PEOffset + 24 + 240
	for i := range secs {
		binary.LittleEndian.PutUint32(b[table+40*i+16:], uint32(len(b)-petest.HeaderSize))
		binary.LittleEndian.PutUint32(b[table+40*i+20:], petest.HeaderSize)
	}
	r := &countingReader{ReaderAt: bytes.NewReader(b)}
	f, err := Parse(r, int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	if r.n > 4*int64(len(b)) {
		t.Errorf("read %d bytes from a %d byte file", r.n, len(b))
	}
	if len(f.Anomalies) == 0 {
		t.Error("overlap was not reported")
	}
}

func TestRecognizesGoPrograms(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f := parseFile(t, exe)
	if f.Go == nil || !strings.HasPrefix(f.Go.Version, "go1.") || !strings.Contains(f.Go.Path, "peek/internal/pe") {
		t.Fatalf("got %+v", f.Go)
	}
}

func parseFile(t *testing.T, path string) *File {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Skip(err)
	}
	return parse(t, b)
}

func TestAgreesWithStandardLibraryOnRealFiles(t *testing.T) {
	sys := filepath.Join(os.Getenv("SystemRoot"), "System32")
	exe, _ := os.Executable()
	for _, path := range []string{exe, filepath.Join(sys, "kernel32.dll"), filepath.Join(sys, "notepad.exe"),
		filepath.Join(sys, "shell32.dll"), filepath.Join(sys, "..", "SysWOW64", "user32.dll")} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			got := parseFile(t, path)
			want, err := stdpe.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer want.Close()
			if len(got.Anomalies) != 0 {
				t.Errorf("anomalies in a normal file: %q", got.Anomalies)
			}
			if len(got.Sections) != len(want.Sections) {
				t.Fatalf("sections: got %d want %d", len(got.Sections), len(want.Sections))
			}
			for i, s := range want.Sections {
				if g := got.Sections[i]; g.Name != s.Name || g.RawSize != s.Size || g.VirtualAddress != s.VirtualAddress {
					t.Errorf("section %d: got %+v want %+v", i, g, s.SectionHeader)
				}
			}
			var have []string
			for _, im := range got.Imports {
				for _, fn := range im.Functions {
					if !im.Delayed && !strings.HasPrefix(fn, "#") {
						have = append(have, fn+":"+im.DLL)
					}
				}
			}
			syms, err := want.ImportedSymbols()
			if err != nil {
				t.Fatal(err)
			}
			slices.Sort(have)
			slices.Sort(syms)
			if !slices.Equal(have, syms) {
				t.Errorf("imports differ: got %d want %d", len(have), len(syms))
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	f.Add(petest.Build(petest.Spec{Sections: []petest.Section{{Name: ".text", Data: []byte{1, 2, 3}, Flags: petest.Code}},
		Imports: []petest.Import{{DLL: "a.dll", Names: []string{"f"}, Ordinals: []uint16{1}}}, Exports: []string{"x"}, Overlay: []byte("tail")}))
	f.Add(petest.Build(petest.Spec{Bits32: true, Imports: []petest.Import{{DLL: "a.dll", Names: []string{"f"}}}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		file, err := Parse(bytes.NewReader(b), int64(len(b)))
		if err == nil && (file.OverlaySize < 0 || file.OverlayOffset+file.OverlaySize > int64(len(b))) {
			t.Fatalf("overlay outside file: %d+%d of %d", file.OverlayOffset, file.OverlaySize, len(b))
		}
	})
}

func TestTableInsideEmptySectionIsDescribedCorrectly(t *testing.T) {
	b := petest.Build(petest.Spec{Sections: []petest.Section{{Name: "UPX0", VirtualSize: 0x4000, Flags: petest.WriteExec}}})
	delayImportDir := petest.PEOffset + 24 + 112 + 8*13
	binary.LittleEndian.PutUint32(b[delayImportDir:], 0x2000)
	f := parse(t, b)
	want := "the delayed import table is only filled in while the program runs"
	if !slices.Equal(f.Anomalies, []string{want}) {
		t.Fatalf("got %q", f.Anomalies)
	}
}
