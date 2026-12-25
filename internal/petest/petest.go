// Package petest builds small synthetic PE files. It is imported only by tests.
package petest

import (
	"bytes"
	"encoding/binary"
)

const (
	Code       = 0x60000020 // code, execute, read
	Data       = 0xC0000040 // initialized data, read, write
	ReadOnly   = 0x40000040 // initialized data, read
	WriteExec  = 0xE0000020 // code, execute, read, write
	HeaderSize = 0x400
	PEOffset   = 0x80

	fileAlign = 0x200
	sectAlign = 0x1000
)

type Section struct {
	Name        string
	Data        []byte
	VirtualSize uint32 // defaults to len(Data)
	Flags       uint32
}

type Import struct {
	DLL      string
	Names    []string
	Ordinals []uint16
}

type Spec struct {
	Bits32   bool
	DLL      bool
	Sections []Section
	Imports  []Import
	Exports  []string
	EntryRVA uint32
	DLLFlags uint16
	Overlay  []byte
}

func align(n, a uint32) uint32 { return (n + a - 1) &^ (a - 1) }

func (s Section) vsize() uint32 {
	if s.VirtualSize != 0 {
		return s.VirtualSize
	}
	return uint32(len(s.Data))
}

func nextRVA(secs []Section) uint32 {
	rva := uint32(sectAlign)
	for _, s := range secs {
		rva += align(max(s.vsize(), 1), sectAlign)
	}
	return rva
}

// Build lays out a PE file from spec.
func Build(spec Spec) []byte {
	le := binary.LittleEndian
	secs := append([]Section(nil), spec.Sections...)
	var dirs [16][2]uint32
	if len(spec.Imports) > 0 {
		base := nextRVA(secs)
		blob := importBlob(spec.Imports, base, spec.Bits32)
		dirs[1] = [2]uint32{base, uint32(len(blob))}
		secs = append(secs, Section{Name: ".idata", Data: blob, Flags: Data})
	}
	if len(spec.Exports) > 0 {
		base := nextRVA(secs)
		blob := exportBlob(spec.Exports, base)
		dirs[0] = [2]uint32{base, uint32(len(blob))}
		secs = append(secs, Section{Name: ".edata", Data: blob, Flags: ReadOnly})
	}

	optSize := 240
	if spec.Bits32 {
		optSize = 224
	}
	h := make([]byte, HeaderSize)
	copy(h, "MZ")
	le.PutUint32(h[0x3c:], PEOffset)
	copy(h[PEOffset:], "PE\x00\x00")
	c := h[PEOffset+4:]
	machine, chars := uint16(0x8664), uint16(0x22)
	if spec.Bits32 {
		machine, chars = 0x14c, 0x102
	}
	if spec.DLL {
		chars |= 0x2000
	}
	le.PutUint16(c, machine)
	le.PutUint16(c[2:], uint16(len(secs)))
	le.PutUint16(c[16:], uint16(optSize))
	le.PutUint16(c[18:], chars)

	o := c[20:]
	dirOff := 112
	if spec.Bits32 {
		dirOff = 96
		le.PutUint16(o, 0x10b)
		le.PutUint32(o[28:], 0x400000)
	} else {
		le.PutUint16(o, 0x20b)
		le.PutUint64(o[24:], 0x140000000)
	}
	le.PutUint32(o[16:], spec.EntryRVA)
	le.PutUint32(o[32:], sectAlign)
	le.PutUint32(o[36:], fileAlign)
	le.PutUint32(o[56:], nextRVA(secs))
	le.PutUint32(o[60:], HeaderSize)
	le.PutUint16(o[68:], 2) // GUI
	le.PutUint16(o[70:], spec.DLLFlags)
	le.PutUint32(o[dirOff-4:], 16)
	for i, d := range dirs {
		le.PutUint32(o[dirOff+8*i:], d[0])
		le.PutUint32(o[dirOff+8*i+4:], d[1])
	}

	body := bytes.Buffer{}
	rva, raw := uint32(sectAlign), uint32(HeaderSize)
	for i, s := range secs {
		e := o[optSize+40*i:]
		rawSize := align(uint32(len(s.Data)), fileAlign)
		copy(e[:8], s.Name)
		le.PutUint32(e[8:], s.vsize())
		le.PutUint32(e[12:], rva)
		le.PutUint32(e[16:], rawSize)
		if rawSize > 0 {
			le.PutUint32(e[20:], raw)
		}
		le.PutUint32(e[36:], s.Flags)
		body.Write(s.Data)
		body.Write(make([]byte, int(rawSize)-len(s.Data)))
		rva += align(max(s.vsize(), 1), sectAlign)
		raw += rawSize
	}
	out := append(h, body.Bytes()...)
	return append(out, spec.Overlay...)
}

func importBlob(imports []Import, base uint32, bits32 bool) []byte {
	le := binary.LittleEndian
	ptr := 8
	if bits32 {
		ptr = 4
	}
	blob := make([]byte, 20*(len(imports)+1))
	for i, im := range imports {
		thunks := len(blob)
		n := len(im.Names) + len(im.Ordinals)
		blob = append(blob, make([]byte, ptr*(n+1))...)
		put := func(slot int, v uint64) {
			if bits32 {
				le.PutUint32(blob[thunks+slot*ptr:], uint32(v))
			} else {
				le.PutUint64(blob[thunks+slot*ptr:], v)
			}
		}
		for j, name := range im.Names {
			put(j, uint64(base)+uint64(len(blob)))
			blob = append(blob, 0, 0)
			blob = append(blob, name...)
			blob = append(blob, 0)
		}
		for j, ord := range im.Ordinals {
			flag := uint64(1) << 63
			if bits32 {
				flag = 1 << 31
			}
			put(len(im.Names)+j, flag|uint64(ord))
		}
		d := 20 * i
		le.PutUint32(blob[d:], base+uint32(thunks))
		le.PutUint32(blob[d+12:], base+uint32(len(blob)))
		le.PutUint32(blob[d+16:], base+uint32(thunks))
		blob = append(blob, im.DLL...)
		blob = append(blob, 0)
	}
	return blob
}

func exportBlob(names []string, base uint32) []byte {
	le := binary.LittleEndian
	blob := make([]byte, 40+4*len(names))
	le.PutUint32(blob[20:], uint32(len(names)))
	le.PutUint32(blob[24:], uint32(len(names)))
	le.PutUint32(blob[32:], base+40)
	for i, n := range names {
		le.PutUint32(blob[40+4*i:], base+uint32(len(blob)))
		blob = append(blob, n...)
		blob = append(blob, 0)
	}
	return blob
}
