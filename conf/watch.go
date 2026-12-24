package conf

import (
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
)

func (p *Conf) Watch(filePath, xDnsPath string, sDnsPath string, reload func()) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("new watcher error: %w", err)
	}
	for _, path := range []string{filePath, xDnsPath, sDnsPath} {
		if path == "" {
			continue
		}
		if err := watcher.Add(path); err != nil {
			watcher.Close()
			return fmt.Errorf("watch %s: %w", path, err)
		}
	}
	go func() {
		defer watcher.Close()
		var pre time.Time
		var delayed <-chan time.Time
		var name string
		for {
			select {
			case e, ok := <-watcher.Events:
				if !ok {
					return
				}
				if e.Has(fsnotify.Chmod) || time.Since(pre) < 10*time.Second {
					continue
				}
				name = e.Name
				pre = time.Now()
				delayed = time.After(5 * time.Second)
			case <-delayed:
				delayed = nil
				switch filepath.Base(strings.TrimSuffix(name, "~")) {
				case filepath.Base(xDnsPath), filepath.Base(sDnsPath):
					log.Println("DNS file changed, reloading...")
				default:
					log.Println("config file changed, reloading...")
				}
				// Parse into a new configuration and serialize replacements.
				// A partial write must never tear down running nodes.
				next := New()
				if err := next.LoadFromPath(filePath); err != nil {
					log.Printf("reload config error: %s", err)
					continue
				}
				*p = *next
				reload()
			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}
				log.Printf("File watcher error: %s", err)
			}
		}
	}()
	return nil
}
