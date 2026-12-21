// Package hrtime is a high-resolution monotonic clock for latency
// measurement. On Windows, Go's monotonic clock follows the system timer
// resolution (often 1–15.6 ms), which makes sub-millisecond latencies read
// as 0; there we use QueryPerformanceCounter instead.
package hrtime

import "time"

// Since returns the elapsed time since a value returned by Now.
func Since(t Stamp) time.Duration { return Now().Sub(t) }

// Stamp is an opaque high-resolution timestamp.
type Stamp int64

// Sub returns s - u.
func (s Stamp) Sub(u Stamp) time.Duration { return ticksToDuration(int64(s) - int64(u)) }
