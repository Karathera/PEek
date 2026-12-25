package pe

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

var (
	errOutside = errors.New("points outside the file")
	errNotYet  = errors.New("is only filled in while the program runs")
	errTooMany = errors.New("has too many entries to be normal")
	errNoEnd   = errors.New("contains a name with no end")
)

// reader refuses any read that is not fully inside the file.
type reader struct {
	r    io.ReaderAt
	size int64
}

func (r reader) at(off, n int64) ([]byte, error) {
	if off < 0 || n < 0 || off > r.size || n > r.size-off {
		return nil, errOutside
	}
	b := make([]byte, n)
	if got, err := r.r.ReadAt(b, off); got < len(b) {
		return nil, fmt.Errorf("could not be read: %w", err)
	}
	return b, nil
}

// cstring reads a NUL-terminated name. Most are short, so it tries a small
// read before a large one.
func (r reader) cstring(off int64) (string, error) {
	for _, limit := range []int64{256, 4096} {
		b, err := r.at(off, max(0, min(limit, r.size-off)))
		if err != nil {
			return "", err
		}
		if i := bytes.IndexByte(b, 0); i >= 0 {
			return clean(b[:i]), nil
		}
	}
	return "", errNoEnd
}

// entropy returns Shannon entropy in bits per byte, from 0 to 8.
func (r reader) entropy(off, n int64) (float64, error) {
	var counts [256]int64
	buf := make([]byte, 64*1024)
	src := io.NewSectionReader(r.r, off, n)
	var total int64
	for {
		got, err := src.Read(buf)
		for _, c := range buf[:got] {
			counts[c]++
		}
		total += int64(got)
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, err
		}
	}
	var h float64
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / float64(total)
			h -= p * math.Log2(p)
		}
	}
	return h, nil
}

// clean escapes everything except printable ASCII, so text from a hostile file
// cannot send control codes to a terminal.
func clean(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			s.WriteByte(c)
		} else {
			fmt.Fprintf(&s, `\x%02x`, c)
		}
	}
	return s.String()
}
