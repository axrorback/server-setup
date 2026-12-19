package ui

import (
	"fmt"
	"io"
	"sync"
	"time"
)

// Spinner is a minimal goroutine-driven spinner for long operations. It is a
// no-op when the writer is not a terminal.
type Spinner struct {
	w       io.Writer
	msg     string
	enabled bool
	stop    chan struct{}
	wg      sync.WaitGroup
}

var frames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// StartSpinner starts a spinner on w with msg when enabled is true.
func StartSpinner(w io.Writer, msg string, enabled bool) *Spinner {
	s := &Spinner{w: w, msg: msg, enabled: enabled, stop: make(chan struct{})}
	if !enabled {
		return s
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		t := time.NewTicker(80 * time.Millisecond)
		defer t.Stop()
		for i := 0; ; i++ {
			fmt.Fprintf(s.w, "\r%s %s", Key.Render(frames[i%len(frames)]), s.msg)
			select {
			case <-s.stop:
				fmt.Fprint(s.w, "\r\033[K")
				return
			case <-t.C:
			}
		}
	}()
	return s
}

// Stop halts the spinner and clears its line.
func (s *Spinner) Stop() {
	if !s.enabled {
		return
	}
	select {
	case <-s.stop:
	default:
		close(s.stop)
	}
	s.wg.Wait()
}
