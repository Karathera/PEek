package pe

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// offset converts an address in the loaded program to a file offset.
func (p *parser) offset(rva uint32) (int64, error) {
	if p.sectAlign < 0x1000 {
		return int64(rva), nil // such files are mapped as they are
	}
	for _, s := range p.f.Sections {
		if rva < s.VirtualAddress {
			continue
		}
		if s.RawSize == 0 || s.RawOffset == 0 {
			if rva-s.VirtualAddress < s.VirtualSize {
				return 0, errNotYet
			}
			continue
		}
		mapped := int64(s.RawSize)
		if s.VirtualSize != 0 {
			mapped = min(mapped, (int64(s.VirtualSize)+0xfff)&^0xfff)
		}
		if delta := int64(rva - s.VirtualAddress); delta < mapped {
			return int64(s.RawOffset&^0x1ff) + delta, nil
		}
	}
	if rva < p.headerSize {
		return int64(rva), nil
	}
	return 0, errOutside
}

func (p *parser) atRVA(rva uint32, n int64) ([]byte, error) {
	off, err := p.offset(rva)
	if err != nil {
		return nil, err
	}
	return p.at(off, n)
}

func (p *parser) nameAt(rva uint32) (string, error) {
	off, err := p.offset(rva)
	if err != nil {
		return "", err
	}
	s, err := p.cstring(off)
	if p.nameBytes += len(s); p.nameBytes > maxNameBytes {
		return "", errTooMany
	}
	return s, err
}

func (p *parser) imports(rva uint32) {
	if rva == 0 {
		return
	}
	for i := range uint32(maxDLLs) {
		d, err := p.atRVA(rva+20*i, 20)
		if err != nil {
			p.note("the import table %v", err)
			return
		}
		lookup, name, thunks := le.Uint32(d), le.Uint32(d[12:]), le.Uint32(d[16:])
		if name == 0 || thunks == 0 {
			return
		}
		if lookup == 0 {
			lookup = thunks
		}
		p.importDLL(name, lookup, false)
	}
	p.note("the import table %v", errTooMany)
}

func (p *parser) delayImports(rva uint32) {
	if rva == 0 {
		return
	}
	for i := range uint32(maxDLLs) {
		d, err := p.atRVA(rva+32*i, 32)
		if err != nil {
			p.note("the delayed import table %v", err)
			return
		}
		name, lookup := le.Uint32(d[4:]), le.Uint32(d[16:])
		if name == 0 || lookup == 0 {
			return
		}
		if le.Uint32(d)&1 == 0 { // old format: full addresses
			name -= uint32(p.imageBase)
			lookup -= uint32(p.imageBase)
		}
		p.importDLL(name, lookup, true)
	}
	p.note("the delayed import table %v", errTooMany)
}

func (p *parser) importDLL(nameRVA, lookup uint32, delayed bool) {
	dll, err := p.nameAt(nameRVA)
	if err != nil {
		p.note("an imported DLL name %v", err)
		return
	}
	im := Import{DLL: dll, Delayed: delayed}
	im.Functions, err = p.functionList(lookup)
	if err != nil {
		p.note("the import list for %s %v", dll, err)
	}
	p.f.Imports = append(p.f.Imports, im)
}

func (p *parser) functionList(lookup uint32) (out []string, err error) {
	width := uint32(4)
	if p.f.Is64 {
		width = 8
	}
	for ; ; lookup += width {
		if p.functions++; p.functions > maxFunctions {
			return out, errTooMany
		}
		b, err := p.atRVA(lookup, int64(width))
		if err != nil {
			return out, err
		}
		v, byOrdinal := uint64(le.Uint32(b)), b[width-1]&0x80 != 0
		if width == 8 {
			v = le.Uint64(b)
		}
		if v == 0 {
			return out, nil
		}
		if byOrdinal {
			out = append(out, fmt.Sprintf("#%d", uint16(v)))
			continue
		}
		name, err := p.nameAt(uint32(v)&0x7fffffff + 2) // skip the 2-byte hint
		if err != nil {
			return out, err
		}
		out = append(out, name)
	}
}

func (p *parser) exports(rva uint32) {
	if rva == 0 {
		return
	}
	d, err := p.atRVA(rva, 40)
	if err != nil {
		p.note("the export table %v", err)
		return
	}
	count, names := le.Uint32(d[24:]), le.Uint32(d[32:])
	if count > maxExports {
		p.note("the export table %v", errTooMany)
		count = maxExports
	}
	for i := range count {
		b, err := p.atRVA(names+4*i, 4)
		if err == nil {
			var s string
			if s, err = p.nameAt(le.Uint32(b)); err == nil {
				p.f.Exports = append(p.f.Exports, s)
			}
		}
		if err != nil {
			p.note("the export table %v", err)
			return
		}
	}
}

var goMagic = []byte("\xff Go buildinf:")

// goInfo looks for the block the Go linker leaves in writable data.
func (p *parser) goInfo() {
	for _, s := range p.f.Sections {
		if !s.Writable() || s.Executable() || s.RawOffset == 0 {
			continue
		}
		off := int64(s.RawOffset)
		b, err := p.at(off, max(0, min(int64(s.RawSize), 1<<20, p.size-off)))
		if err != nil {
			continue
		}
		if i := bytes.Index(b, goMagic); i >= 0 && len(b)-i > 32 {
			p.f.Go = readGoInfo(b[i:])
			return
		}
	}
}

func readGoInfo(b []byte) *GoInfo {
	if b[15]&2 == 0 {
		return &GoInfo{Version: "older than go1.18"}
	}
	version, rest := lengthPrefixed(b[32:])
	module, _ := lengthPrefixed(rest)
	info := &GoInfo{Version: clean(version[:min(len(version), 64)])}
	if _, after, ok := bytes.Cut(module, []byte("path\t")); ok {
		path, _, _ := bytes.Cut(after, []byte("\n"))
		info.Path = clean(path[:min(len(path), 256)])
	}
	return info
}

func lengthPrefixed(b []byte) (value, rest []byte) {
	n, used := binary.Uvarint(b)
	if used <= 0 {
		return nil, nil
	}
	b = b[used:]
	n = min(n, uint64(len(b)))
	return b[:n], b[n:]
}
