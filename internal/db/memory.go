package db

import (
	"context"

	"github.com/shirou/gopsutil/v4/process"
)

// ProcessMemory sums the resident memory of all processes whose name matches
// one of names. It is the default MemoryFunc.
func ProcessMemory(ctx context.Context, names []string) uint64 {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return 0
	}
	var total uint64
	for _, p := range procs {
		name, err := p.NameWithContext(ctx)
		if err != nil || !want[name] {
			continue
		}
		if mi, err := p.MemoryInfoWithContext(ctx); err == nil {
			total += mi.RSS
		}
	}
	return total
}
