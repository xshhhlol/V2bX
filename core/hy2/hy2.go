// Package hy2 is the independent Hysteria 2 server used by V2bX nodes.
// Keep server upgrades and panel audit hooks here and in third_party/hysteria-core.
// The sing-box Hysteria 2 inbound is a separate implementation and is not used
// by this deployment. Keep wire compatibility with existing clients.
package hy2

import (
	"errors"
	"sync"

	"github.com/InazumaV/V2bX/conf"
	vCore "github.com/InazumaV/V2bX/core"
	"go.uber.org/zap"
)

var _ vCore.Core = (*Hysteria2)(nil)

type Hysteria2 struct {
	nodesMu  sync.RWMutex
	Hy2nodes map[string]Hysteria2node
	Logger   *zap.Logger
}

func init() {
	vCore.RegisterCore("hysteria2", New)
}

func New(c *conf.CoreConfig) (vCore.Core, error) {
	loglever := "error"
	if c.Hysteria2Config.LogConfig.Level != "" {
		loglever = c.Hysteria2Config.LogConfig.Level
	}
	log, err := initLogger(loglever, "console")
	if err != nil {
		return nil, err
	}
	return &Hysteria2{
		Hy2nodes: make(map[string]Hysteria2node),
		Logger:   log,
	}, nil
}

func (h *Hysteria2) Protocols() []string {
	return []string{
		"hysteria2",
	}
}

func (h *Hysteria2) Start() error {
	return nil
}

func (h *Hysteria2) Close() error {
	h.nodesMu.Lock()
	nodes := h.Hy2nodes
	h.Hy2nodes = make(map[string]Hysteria2node)
	h.nodesMu.Unlock()
	var err error
	for _, n := range nodes {
		err = errors.Join(err, n.close())
	}
	return err
}

func (h *Hysteria2) Type() string {
	return "hysteria2"
}
