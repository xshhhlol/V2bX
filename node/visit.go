package node

import (
	"context"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	log "github.com/sirupsen/logrus"
)

func (c *Controller) refreshVisits(ctx context.Context) {
	rules, etag, err := c.apiClient.VisitRules(ctx, c.visitEtag)
	if err == nil && rules != nil {
		err = c.visits.Update(rules)
		if err == nil {
			c.visitEtag = etag
		}
	}
	if err != nil && ctx.Err() == nil {
		log.WithField("node", c.apiClient.NodeId).WithError(err).Warn("Refresh visit rules failed")
	}
}

func (c *Controller) flushVisits(ctx context.Context) {
	if n := c.visits.Dropped(); n > 0 {
		log.WithField("dropped", n).Warn("Visit queue full")
	}
	for i := 0; i < 9; i++ {
		if c.visitCount == 0 {
			batch := c.visits.Batch()
			if len(batch) == 0 {
				return
			}
			pending, err := panel.NewReportBatch(batch)
			if err != nil {
				log.WithError(err).Warn("Encode visit batch")
				return
			}
			c.visitPending, c.visitCount = pending, len(batch)
		}
		if err := c.apiClient.ReportVisitBatch(ctx, c.visitPending); err != nil {
			if ctx.Err() == nil {
				log.WithError(err).Warn("Visit batch retained for retry")
			}
			return
		}
		c.visits.Confirm(c.visitCount)
		c.visitPending, c.visitCount = panel.ReportBatch{}, 0
	}
}

func (c *Controller) startVisits(interval time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	c.stopVisits = cancel
	c.visitDone = make(chan struct{})
	c.visitInterval = make(chan time.Duration, 1)
	if interval <= 0 {
		interval = time.Minute
	}
	go func() {
		defer close(c.visitDone)
		refresh := time.NewTicker(interval)
		defer refresh.Stop()
		flush := time.NewTicker(5 * time.Second)
		defer flush.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case d := <-c.visitInterval:
				refresh.Reset(d)
			case <-refresh.C:
				c.refreshVisits(ctx)
			case <-flush.C:
				c.flushVisits(ctx)
			}
		}
	}()
}
