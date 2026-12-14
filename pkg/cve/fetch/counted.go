package fetch

import (
	"errors"
	"io"
)

// MaxDecompressed is the most a parser reads of a decompressed file
// (Decompressed). Measured on 2026-12-13, decompressed: the debsecan feed
// for trixie 21.6 MB, resolute's pkg OVAL 67 MB (67132915 bytes), jammy's
// 186 MB (186338715 bytes). Jammy's is over the 128 MiB this was before,
// so 256 MiB (268435456 bytes), 44% above jammy's.
const MaxDecompressed int64 = 256 << 20

// ErrTooLarge is a decompressed file larger than MaxDecompressed.
var ErrTooLarge = errors.New("fetch: decompressed file larger than allowed")

// Counted counts what is read through it, and fails once that passes its
// cap: a file too large is an error, never read as cut short at the cap.
type Counted struct {
	r      io.Reader
	n, max int64
}

// Decompressed wraps r, a decompressor over a cached file, at
// MaxDecompressed.
func Decompressed(r io.Reader) *Counted { return newCounted(r, MaxDecompressed) }

func newCounted(r io.Reader, max int64) *Counted { return &Counted{r: r, max: max} }

// N is how many bytes have been read through c, up to its cap.
func (c *Counted) N() int64 { return min(c.n, c.max) }

// Read reads from the wrapped reader. Once more than the cap has come
// through, it returns ErrTooLarge, and the bytes up to the cap only, from
// then on.
func (c *Counted) Read(p []byte) (int, error) {
	if c.n > c.max {
		return 0, ErrTooLarge
	}
	// One byte past the cap is enough to tell.
	if room := c.max - c.n + 1; int64(len(p)) > room {
		p = p[:room]
	}
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.max {
		return n - int(c.n-c.max), ErrTooLarge
	}
	return n, err
}
