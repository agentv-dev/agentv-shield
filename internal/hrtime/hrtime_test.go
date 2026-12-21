package hrtime

import (
	"testing"
	"time"
)

func TestResolution(t *testing.T) {
	// Two back-to-back reads separated by a short busy loop must differ.
	a := Now()
	x := 0
	for i := 0; i < 20000; i++ {
		x += i
	}
	d := Since(a)
	if d <= 0 || d > 50*time.Millisecond {
		t.Fatalf("implausible elapsed %s (x=%d)", d, x)
	}
	s := Now()
	time.Sleep(20 * time.Millisecond)
	if e := Since(s); e < 15*time.Millisecond || e > 200*time.Millisecond {
		t.Fatalf("sleep 20ms measured as %s", e)
	}
}
