package task

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestRestartFromCallback(t *testing.T) {
	var calls atomic.Int32
	var task Task
	ran := make(chan struct{})
	task.Interval = time.Hour
	task.Execute = func() error {
		if calls.Add(1) == 1 {
			task.Close()
			task.Start(false)
			task.SetInterval(time.Millisecond)
			return errors.New("old run failed")
		}
		task.SetInterval(time.Hour)
		close(ran)
		return nil
	}
	task.Start(true)
	select {
	case <-ran:
	case <-time.After(time.Second):
		t.Fatal("replacement never ran")
	}
	task.CloseAndWait()
	if calls.Load() != 2 {
		t.Fatal(calls.Load())
	}
}

func TestChangeDuringExecution(t *testing.T) {
	var calls atomic.Int32
	start := make(chan struct{})
	release := make(chan struct{})
	second := make(chan struct{})
	task := &Task{Interval: time.Hour}
	task.Execute = func() error {
		switch calls.Add(1) {
		case 1:
			close(start)
			<-release
		case 2:
			close(second)
		}
		return nil
	}
	task.Start(true)
	<-start
	task.SetInterval(time.Millisecond)
	time.Sleep(10 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatal("overlapping executions")
	}
	close(release)
	select {
	case <-second:
	case <-time.After(time.Second):
		t.Fatal("interval not applied")
	}
	task.CloseAndWait()
}
