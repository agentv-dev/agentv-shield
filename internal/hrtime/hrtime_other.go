//go:build !windows

package hrtime

import "time"

var base = time.Now()

// Now returns the current high-resolution timestamp (Go's monotonic clock
// is nanosecond-resolution on Unix).
func Now() Stamp { return Stamp(time.Since(base)) }

func ticksToDuration(d int64) time.Duration { return time.Duration(d) }
