package task

import (
	"sync"
	"time"
)

type Task struct {
	Interval time.Duration
	Execute  func() error
	access   sync.Mutex
	current  *run
}

type run struct {
	stop, done chan struct{}
	changed    chan struct{}
}

func (t *Task) Start(first bool) error {
	t.access.Lock()
	defer t.access.Unlock()
	if t.current != nil {
		return nil
	}
	r := &run{make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)}
	t.current = r
	go t.loop(r, first)
	return nil
}

func (t *Task) loop(r *run, first bool) {
	defer func() {
		t.access.Lock()
		if t.current == r {
			t.current = nil
		}
		close(r.done)
		t.access.Unlock()
	}()
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		t.access.Lock()
		if t.current != r {
			t.access.Unlock()
			return
		}
		interval := t.Interval
		t.access.Unlock()
		if !first {
			if timer == nil {
				timer = time.NewTimer(interval)
			} else {
				timer.Reset(interval)
			}
			select {
			case <-r.stop:
				return
			case <-r.changed:
				continue
			case <-timer.C:
			}
		}
		first = false
		select {
		case <-r.stop:
			return
		default:
		}
		if err := t.Execute(); err != nil {
			return
		}
	}
}

// Change the delay without starting another goroutine, even from Execute.
func (t *Task) SetInterval(d time.Duration) {
	t.access.Lock()
	defer t.access.Unlock()
	if d <= 0 || d == t.Interval {
		return
	}
	t.Interval = d
	if r := t.current; r != nil {
		select {
		case r.changed <- struct{}{}:
		default:
		}
	}
}

func (t *Task) stop() *run {
	t.access.Lock()
	defer t.access.Unlock()
	r := t.current
	if r != nil {
		t.current = nil
		close(r.stop)
	}
	return r
}

func (t *Task) Close() { t.stop() }

// CloseAndWait is for external shutdown, never for the task's own callback.
func (t *Task) CloseAndWait() {
	if r := t.stop(); r != nil {
		<-r.done
	}
}
