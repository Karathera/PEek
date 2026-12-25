// Package pe reads Windows executables. It treats every offset, count and size
// in the file as hostile: reads are bounds-checked and all work is capped.
package pe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
)

// ErrNotPE means the file is not a Windows executable at all, as opposed to a
// damaged one.
var ErrNotPE = errors.New("not a Windows program")

const (
	maxSections  = 96 // the Windows loader's own limit
	maxDLLs      = 1024
	maxFunctions = 65536
	maxExports   = 65536
	maxNameBytes = 8 << 20
	maxAnomalies = 20
)

const (
	FlagExecute = 0x20000000
	FlagWrite   = 0x80000000
)

type Section struct {
	Name           string  `json:"name"`
	VirtualAddress uint32  `json:"virtual_address"`
	VirtualSize    uint32  `json:"virtual_size"`
	RawOffset      uint32  `json:"raw_offset"`
	RawSize        uint32  `json:"raw_size"`
	Flags          uint32  `json:"flags"`
	Entropy        float64 `json:"entropy"`
}

func (s Section) Executable() bool { return s.Flags&FlagExecute != 0 }
func (s Section) Writable() bool   { return s.Flags&FlagWrite != 0 }

type Import struct {
	DLL       string   `json:"dll"`
	Functions []string `json:"functions"`
	Delayed   bool     `json:"delayed,omitempty"`
}

// GoInfo is what the Go linker recorded. It is easy to fake.
type GoInfo struct {
	Version string `json:"version"`
	Path    string `json:"path,omitempty"`
}

type File struct {
	Machine       uint16    `json:"machine"`
	Is64          bool      `json:"is_64bit"`
	IsDLL         bool      `json:"is_dll"`
	IsDotNet      bool      `json:"is_dotnet"`
	Subsystem     uint16    `json:"subsystem"`
	DLLFlags      uint16    `json:"dll_characteristics"`
	EntryPoint    uint32    `json:"entry_point"`
	Sections      []Section `json:"sections"`
	Imports       []Import  `json:"imports"`
	Exports       []string  `json:"exports"`
	OverlayOffset int64     `json:"overlay_offset,omitempty"`
	OverlaySize   int64     `json:"overlay_size"`
	Go            *GoInfo   `json:"go,omitempty"`
	Anomalies     []string  `json:"anomalies"`
}

type directory struct{ rva, size uint32 }

type parser struct {
	reader
	f           *File
	imageBase   uint64
	sectAlign   uint32
	headerSize  uint32
	symbolsAt   int64
	symbolCount int64
	dirs        [16]directory
	functions   int
	nameBytes   int
}

var le = binary.LittleEndian

// Parse reads a PE file. Damage that still leaves a readable file is listed in
// File.Anomalies rather than returned as an error.
func Parse(r io.ReaderAt, size int64) (*File, error) {
	p := &parser{reader: reader{r, size}, f: &File{
		Sections: []Section{}, Imports: []Import{}, Exports: []string{}, Anomalies: []string{}}}
	table, count, err := p.headers()
	if err != nil {
		return nil, err
	}
	p.sections(table, count)
	p.overlay()
	p.imports(p.dirs[1].rva)
	p.delayImports(p.dirs[13].rva)
	p.exports(p.dirs[0].rva)
	p.goInfo()
	return p.f, nil
}

func (p *parser) note(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if len(p.f.Anomalies) < maxAnomalies && !slices.Contains(p.f.Anomalies, msg) {
		p.f.Anomalies = append(p.f.Anomalies, msg)
	}
}

func (p *parser) headers() (table int64, count int, err error) {
	dos, err := p.at(0, 64)
	if err != nil || string(dos[:2]) != "MZ" {
		return 0, 0, ErrNotPE
	}
	start := int64(le.Uint32(dos[0x3c:]))
	h, err := p.at(start, 24)
	if err != nil || string(h[:4]) != "PE\x00\x00" {
		return 0, 0, ErrNotPE
	}
	f := p.f
	f.Machine = le.Uint16(h[4:])
	count = int(le.Uint16(h[6:]))
	p.symbolsAt, p.symbolCount = int64(le.Uint32(h[12:])), int64(le.Uint32(h[16:]))
	optSize := int64(le.Uint16(h[20:]))
	f.IsDLL = le.Uint16(h[22:])&0x2000 != 0

	opt, err := p.at(start+24, optSize)
	if err != nil {
		return 0, 0, fmt.Errorf("damaged file: main header %w", err)
	}
	dirStart := 96
	if len(opt) >= 2 {
		switch le.Uint16(opt) {
		case 0x10b:
		case 0x20b:
			f.Is64, dirStart = true, 112
		default:
			return 0, 0, errors.New("damaged file: unknown header type")
		}
	}
	if len(opt) < dirStart {
		return 0, 0, errors.New("damaged file: main header is too short")
	}
	if f.Is64 {
		p.imageBase = le.Uint64(opt[24:])
	} else {
		p.imageBase = uint64(le.Uint32(opt[28:]))
	}
	f.EntryPoint = le.Uint32(opt[16:])
	p.sectAlign = le.Uint32(opt[32:])
	p.headerSize = le.Uint32(opt[60:])
	f.Subsystem = le.Uint16(opt[68:])
	f.DLLFlags = le.Uint16(opt[70:])
	n := min(int64(le.Uint32(opt[dirStart-4:])), 16, int64(len(opt)-dirStart)/8)
	for i := range int(n) {
		d := opt[dirStart+8*i:]
		p.dirs[i] = directory{le.Uint32(d), le.Uint32(d[4:])}
	}
	f.IsDotNet = p.dirs[14].rva != 0
	return start + 24 + optSize, count, nil
}

func (p *parser) sections(table int64, count int) {
	if count > maxSections {
		p.note("the file lists %d sections, more than Windows allows", count)
		count = maxSections
	}
	budget := p.size // sections that do not overlap can never exceed this
	for i := range count {
		h, err := p.at(table+int64(40*i), 40)
		if err != nil {
			p.note("the section table %v", err)
			return
		}
		s := Section{
			Name:        p.sectionName(h[:8]),
			VirtualSize: le.Uint32(h[8:]), VirtualAddress: le.Uint32(h[12:]),
			RawSize: le.Uint32(h[16:]), RawOffset: le.Uint32(h[20:]),
			Flags: le.Uint32(h[36:]),
		}
		off, n := int64(s.RawOffset), int64(s.RawSize)
		if off == 0 {
			n = 0
		}
		if off+n > p.size {
			p.note("section %s continues past the end of the file", s.Name)
			n = max(0, p.size-off)
		}
		if n > budget {
			p.note("sections overlap inside the file")
		} else if n > 0 {
			budget -= n
			if s.Entropy, err = p.entropy(off, n); err != nil {
				p.note("section %s could not be read", s.Name)
			}
		}
		p.f.Sections = append(p.f.Sections, s)
	}
}

// sectionName resolves "/123" names, which point into the symbol string table.
func (p *parser) sectionName(raw []byte) string {
	if i := bytes.IndexByte(raw, 0); i >= 0 {
		raw = raw[:i]
	}
	if len(raw) > 1 && raw[0] == '/' && p.symbolsAt != 0 {
		if off, err := strconv.ParseUint(string(raw[1:]), 10, 32); err == nil {
			if s, err := p.cstring(p.symbolsAt + 18*p.symbolCount + int64(off)); err == nil {
				return s
			}
		}
	}
	return clean(raw)
}

// overlay finds data after everything the headers account for: sections, the
// symbol table and the signature.
func (p *parser) overlay() {
	end := min(int64(p.headerSize), p.size)
	for _, s := range p.f.Sections {
		if s.RawOffset != 0 && s.RawSize != 0 {
			end = max(end, min(int64(s.RawOffset)+int64(s.RawSize), p.size))
		}
	}
	if p.symbolsAt != 0 {
		strs := p.symbolsAt + 18*p.symbolCount
		if b, err := p.at(strs, 4); err == nil && strs+int64(le.Uint32(b)) <= p.size {
			end = max(end, strs+int64(le.Uint32(b)))
		}
	}
	start, stop := end, p.size
	// Unlike every other directory, this one holds a file offset.
	if at, n := int64(p.dirs[4].rva), int64(p.dirs[4].size); n > 0 {
		switch {
		case at+n > p.size:
			p.note("the signature data continues past the end of the file")
		case at >= end && at-end >= 8: // up to 7 bytes is alignment padding
			stop = at
		case at >= end:
			start = at + n
		}
	}
	if stop > start {
		p.f.OverlayOffset, p.f.OverlaySize = start, stop-start
	}
}
