package node

import (
	"fmt"

	log "github.com/sirupsen/logrus"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	vCore "github.com/InazumaV/V2bX/core"
)

type reportKey struct {
	host, kind, name string
	id               int
}
type unconfirmed struct {
	pending panel.ReportBatch
	queued  map[int][2]int64
}

func (c *Controller) reportKey() reportKey {
	return reportKey{c.apiClient.APIHost, c.apiClient.NodeType, c.Options.Name, c.apiClient.NodeId}
}

type Node struct {
	// Preserve unacknowledged traffic across an in-process file reload.
	outstanding map[reportKey]unconfirmed
	controllers []*Controller
}

func New() *Node {
	return &Node{}
}

func (n *Node) Start(nodes []conf.NodeConfig, core vCore.Core) error {
	n.controllers = make([]*Controller, 0, len(nodes))
	for i := range nodes {
		p, err := panel.New(&nodes[i].ApiConfig)
		if err != nil {
			return err
		}
		// Register controller service
		controller := NewController(core, p, &nodes[i].Options)
		key := controller.reportKey()
		if old, ok := n.outstanding[key]; ok {
			controller.pending, controller.queued = old.pending, old.queued
		}
		err = controller.Start()
		if err != nil {
			return fmt.Errorf("start node controller [%s-%s-%d] error: %s",
				nodes[i].ApiConfig.APIHost,
				nodes[i].ApiConfig.NodeType,
				nodes[i].ApiConfig.NodeID,
				err)
		}
		delete(n.outstanding, key)
		n.controllers = append(n.controllers, controller)
	}
	return nil
}

func (n *Node) Close() {
	for _, c := range n.controllers {
		err := c.Close()
		if c.pending.ID != "" || len(c.queued) > 0 {
			if n.outstanding == nil {
				n.outstanding = make(map[reportKey]unconfirmed)
			}
			n.outstanding[c.reportKey()] = unconfirmed{pending: c.pending, queued: c.queued}
		}
		if err != nil {
			log.WithError(err).Error("Close node failed")
		}
	}
	n.controllers = nil
}
