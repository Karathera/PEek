package trust

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func verify(t *testing.T, path string) Result {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	return Verify(f)
}

func windowsFile(parts ...string) string {
	return filepath.Join(append([]string{os.Getenv("SystemRoot")}, parts...)...)
}

// changedCopy copies a file and flips one byte in the middle.
func changedCopy(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Skip(err)
	}
	b[len(b)/2] ^= 0xff
	out := filepath.Join(t.TempDir(), "changed.exe")
	if err := os.WriteFile(out, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestUnsignedFile(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if r := verify(t, exe); r.Status != Unsigned || r.Signer != "" {
		t.Fatalf("got %+v", r)
	}
}

func TestFileWithItsOwnSignature(t *testing.T) {
	r := verify(t, windowsFile("explorer.exe"))
	if r.Status != Valid || r.Catalog || !strings.Contains(r.Signer, "Microsoft") {
		t.Fatalf("got %+v", r)
	}
}

func TestFileSignedThroughWindowsCatalog(t *testing.T) {
	r := verify(t, windowsFile("System32", "cmd.exe"))
	if r.Status != Valid || !r.Catalog || !strings.Contains(r.Signer, "Microsoft") {
		t.Fatalf("got %+v", r)
	}
}

func TestFileChangedAfterSigning(t *testing.T) {
	if r := verify(t, changedCopy(t, windowsFile("explorer.exe"))); r.Status != Tampered {
		t.Fatalf("got %+v", r)
	}
}

func TestChangedCatalogFileIsNotTrusted(t *testing.T) {
	if r := verify(t, changedCopy(t, windowsFile("System32", "cmd.exe"))); r.Status != Unsigned {
		t.Fatalf("got %+v", r)
	}
}
