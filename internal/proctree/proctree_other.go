//go:build !windows && !linux && !darwin

package proctree

import "errors"

// Other systems: descendants are not sampled; only the root command is recorded.
type osState struct{}

//lint:ignore U1000 kept for the shared tracked struct; handles are Windows-only
type osHandle = int

func (osState) list() ([]Proc, error) { return nil, errors.ErrUnsupported }

func (osState) details(*tracked) {}

func (osState) exited(*tracked, bool) (int, bool, bool) { return 0, false, false }

func (osState) release(*tracked) {}
func cwd(uint32) string          { return "" }
