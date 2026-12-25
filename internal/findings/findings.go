// Package findings turns facts about a program into plain-language findings.
// Nothing here ever concludes that a file is safe.
package findings

import (
	"fmt"
	"slices"
	"strings"

	"peek/internal/pe"
	"peek/internal/trust"
)

type Level string

const (
	Warn Level = "WARN" // look into this before running the file
	Info Level = "INFO" // worth knowing, common in ordinary programs
)

type Finding struct {
	ID       string `json:"id"`
	Level    Level  `json:"level"`
	Title    string `json:"title"`
	Why      string `json:"why"`
	Harmless string `json:"harmless"`
}

const (
	packedEntropy = 7.2  // ordinary code sits around 6 to 6.8, compressed data near 8
	minEntropy    = 1024 // entropy means little for very small sections
	fewImports    = 8

	flagASLR = 0x40
	flagDEP  = 0x100
)

// Evaluate returns warnings first, then information.
func Evaluate(f *pe.File, sig trust.Result) []Finding {
	out := []Finding{}
	add := func(level Level, id, title, why, harmless string) {
		out = append(out, Finding{id, level, title, why, harmless})
	}
	signature(sig, add)
	structure(f, add)
	sections(f, add)
	behavior(f, add)
	slices.SortStableFunc(out, func(a, b Finding) int { return rank(a.Level) - rank(b.Level) })
	return out
}

type adder func(level Level, id, title, why, harmless string)

func rank(l Level) int {
	if l == Warn {
		return 0
	}
	return 1
}

func signature(sig trust.Result, add adder) {
	switch sig.Status {
	case trust.Tampered:
		add(Warn, "signature-tampered", "The file was changed after it was signed",
			"The contents no longer match the signature, so someone or something modified the file.",
			"A damaged or incomplete download. Get a fresh copy from the publisher.")
	case trust.Untrusted:
		add(Warn, "signature-untrusted", "Windows does not trust the signature",
			"Anyone can create a certificate with any name on it. This one does not lead to an authority Windows trusts, or is no longer valid.",
			"A developer's own test certificate, or an old program whose certificate expired.")
	case trust.Unknown:
		add(Warn, "signature-unknown", "Windows could not check the signature",
			"Without a result, the publisher is unconfirmed.",
			"A problem with this PC's certificate services rather than the file.")
	case trust.Unsigned:
		add(Info, "unsigned", "Not signed",
			"Nothing proves who made this file. Compare its SHA-256 with one published on the maker's own site.",
			"Many small and open-source projects do not pay for signing, and your own builds are unsigned by default.")
	}
}

func structure(f *pe.File, add adder) {
	for _, a := range f.Anomalies {
		add(Warn, "malformed", "Damaged or unusual structure: "+a,
			"Malformed files are sometimes built this way to confuse security tools.",
			"An incomplete download, or an unusual build tool.")
	}
	if oddEntryPoint(f) {
		add(Warn, "odd-entry-point", "Starts running outside its code sections",
			"Normal compilers place the starting point in code. Packers and file infectors often move it.",
			"Some copy-protection tools do this too.")
	}
	if f.OverlaySize > 0 {
		add(Info, "appended-data", fmt.Sprintf("%s of extra data after the end of the program", Size(f.OverlaySize)),
			"Windows ignores this data when loading the program, but the program can read it.",
			"Installers and self-extracting archives normally store their contents here.")
	}
	var missing []string
	if f.DLLFlags&flagASLR == 0 {
		missing = append(missing, "ASLR")
	}
	if f.DLLFlags&flagDEP == 0 && !f.Is64 { // always on for 64-bit programs
		missing = append(missing, "DEP")
	}
	if len(missing) > 0 {
		add(Info, "missing-protections", "Built without "+strings.Join(missing, " and "),
			"These protections make bugs in a program harder to exploit.",
			"Common in older programs. If this is your build, turn them on in the linker settings.")
	}
	if f.Go != nil {
		add(Info, "go-program", "Looks like a Go program",
			"Go programs look up many Windows functions while running, so the import list does not show everything they can do.",
			"Normal for Go. The marker is easy to fake, so it does not cancel any other finding.")
	}
}

func oddEntryPoint(f *pe.File) bool {
	if f.IsDotNet || (f.IsDLL && f.EntryPoint == 0) {
		return false
	}
	for _, s := range f.Sections {
		end := uint64(s.VirtualAddress) + uint64(max(s.VirtualSize, s.RawSize))
		if f.EntryPoint >= s.VirtualAddress && uint64(f.EntryPoint) < end {
			return !s.Executable()
		}
	}
	return true
}

func sections(f *pe.File, add adder) {
	var compressed []string
	for _, s := range f.Sections {
		if s.Executable() && s.Writable() {
			add(Warn, "writable-code", fmt.Sprintf("Section %s can be changed while it runs", s.Name),
				"Code that rewrites itself can hide what it does until it is running.",
				"Packers that only shrink a program, such as UPX, also need this.")
		}
		if s.Executable() && s.RawSize == 0 && s.VirtualSize > 0 {
			add(Warn, "empty-code", fmt.Sprintf("Code section %s is empty in the file", s.Name),
				"The real code is unpacked into it at run time, so checking the file does not show it.",
				"Packers that only shrink a program, such as UPX, work this way.")
		}
		if s.Entropy < packedEntropy || s.RawSize < minEntropy {
			continue
		}
		if s.Executable() || !ordinaryData(s.Name) {
			add(Warn, "high-entropy-code", fmt.Sprintf("Section %s has entropy %.2f: likely packed or encrypted", s.Name, s.Entropy),
				"Its real contents are hidden until the program runs.",
				"Commercial copy protection, or compression to reduce size.")
		} else {
			compressed = append(compressed, s.Name)
		}
	}
	if len(compressed) > 0 {
		add(Info, "high-entropy-data", "Holds compressed or encrypted data in "+strings.Join(compressed, ", "),
			"A hidden program could be stored there.",
			"Icons, images, embedded files and debug data are usually compressed.")
	}
}

func ordinaryData(name string) bool {
	switch name {
	case ".rsrc", ".data", ".rdata", ".reloc", ".pdata":
		return true
	}
	return strings.HasPrefix(name, ".zdebug_") || strings.HasPrefix(name, ".debug_")
}

func behavior(f *pe.File, add adder) {
	names, total := map[string]bool{}, 0
	for _, im := range f.Imports {
		total += len(im.Functions)
		for _, fn := range im.Functions {
			names[fn] = true
		}
	}
	// has also matches the A and W variants of a Windows function.
	has := func(list ...string) bool {
		return slices.ContainsFunc(list, func(n string) bool { return names[n] || names[n+"A"] || names[n+"W"] })
	}

	if has("WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory") &&
		has("CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread",
			"QueueUserAPC", "NtQueueApcThread", "SetThreadContext", "NtSetContextThread") {
		add(Warn, "process-injection", "Can write to and start code in another process",
			"Malware uses this to hide inside trusted programs.",
			"Debuggers, game overlays, accessibility tools and security software need it too.")
	}
	// Drivers and boot programs legitimately import little or nothing.
	desktop := f.Subsystem == 2 || f.Subsystem == 3
	if desktop && !f.IsDotNet && !f.IsDLL && (total == 0 || total <= fewImports && has("GetProcAddress") && has("LoadLibrary", "LoadLibraryEx")) {
		add(Warn, "hidden-imports", fmt.Sprintf("Lists only %d Windows functions", total),
			"It probably finds the rest while running, which hides what it can do.",
			"Packed programs and very small tools look like this.")
	}
	if has("SetWindowsHookEx", "GetAsyncKeyState", "RegisterRawInputDevices") {
		add(Info, "input-monitoring", "Can watch keyboard or mouse input",
			"Keyloggers use these functions.",
			"Games, hotkey tools and many ordinary desktop programs use them too.")
	}
	if has("URLDownloadToFile", "URLDownloadToCacheFile") {
		add(Info, "downloads-files", "Can download files directly to disk",
			"What it downloads is not part of this file, so it cannot be checked here.",
			"Online installers and updaters do this.")
	}
	if has("CreateService") {
		add(Info, "installs-service", "Can install a Windows service",
			"Services can start with Windows and run with high privileges.",
			"Drivers, backup tools and many installers need one.")
	}
}

// Size formats a byte count for people.
func Size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}
