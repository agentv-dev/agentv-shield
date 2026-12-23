//go:build !windows

package proctree

// activity has no cheap signal here: every sample is taken.
type activity struct{}

func (*activity) busy(uint32, map[uint32]*tracked) bool { return true }
func (*activity) close()                                {}
