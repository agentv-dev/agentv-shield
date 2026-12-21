//go:build windows

package hrtime

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	k32      = windows.NewLazySystemDLL("kernel32.dll")
	qpc      = k32.NewProc("QueryPerformanceCounter")
	qpf      = k32.NewProc("QueryPerformanceFrequency")
	freq     int64
	fallback = time.Now()
)

func init() {
	if r, _, _ := qpf.Call(uintptr(unsafe.Pointer(&freq))); r == 0 {
		freq = 0
	}
}

// Now returns the current high-resolution timestamp.
func Now() Stamp {
	if freq == 0 {
		return Stamp(time.Since(fallback))
	}
	var c int64
	qpc.Call(uintptr(unsafe.Pointer(&c)))
	return Stamp(c)
}

func ticksToDuration(d int64) time.Duration {
	if freq == 0 {
		return time.Duration(d)
	}
	return time.Duration(d/freq*int64(time.Second) + (d%freq)*int64(time.Second)/freq)
}
