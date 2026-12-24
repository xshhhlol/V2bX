package node

import (
	"context"

	"github.com/InazumaV/V2bX/api/panel"
	log "github.com/sirupsen/logrus"
)

// Keep at most one immutable in-flight request and one aggregate per UID.
// New bytes are never merged into a request the panel might already have seen.
func (c *Controller) queueTraffic(users []panel.UserTraffic) {
	if len(users) == 0 {
		return
	}
	if c.queued == nil {
		c.queued = make(map[int][2]int64, len(users))
	}
	for _, t := range users {
		n := c.queued[t.UID]
		c.queued[t.UID] = [2]int64{n[0] + t.Upload, n[1] + t.Download}
		if c.traffic != nil {
			c.traffic[t.UID] += t.Upload + t.Download
		}
	}
}

// The sole report task owns pending. Shutdown joins the task before flushing.
func (c *Controller) flushTraffic(ctx context.Context) error {
	for range 2 {
		if c.pending.ID == "" {
			c.stateMu.Lock()
			if len(c.queued) == 0 {
				c.stateMu.Unlock()
				return nil
			}
			batch, err := panel.NewReportBatch(c.queued)
			if err == nil {
				c.queued = nil
			}
			c.stateMu.Unlock()
			if err != nil {
				return err
			}
			c.pending = batch
		}
		var err error
		if ctx == nil {
			err = c.apiClient.ReportTrafficBatch(c.pending)
		} else {
			err = c.apiClient.ReportTrafficContext(ctx, c.pending)
		}
		if err != nil {
			return err
		}
		c.pending = panel.ReportBatch{}
	}
	return nil
}

func (c *Controller) reportUserTrafficTask() error {
	c.stateMu.Lock()
	var online *[]panel.OnlineUser
	var traffic []panel.UserTraffic
	if !c.nodeDown {
		var err error
		traffic, err = c.server.GetUserTrafficSlice(c.tag, true)
		if err != nil {
			log.WithError(err).Warn("Collect user traffic")
		} else {
			c.queueTraffic(traffic)
			online, err = c.limiter.GetOnlineDevice()
			if err != nil {
				log.WithError(err).Warn("Collect online devices")
			}
		}
	}
	c.stateMu.Unlock()
	if err := c.flushTraffic(nil); err != nil {
		log.WithField("tag", c.tag).WithError(err).Warn("Traffic batch retained for retry")
	}
	if online != nil && len(*online) > 0 {
		data := onlineUsers(*online, traffic, c.Options.DeviceOnlineMinTraffic*1000)
		if len(data) > 0 {
			if err := c.apiClient.ReportNodeOnlineUsers(&data); err != nil {
				log.WithField("tag", c.tag).WithError(err).Warn("Report online users failed")
			}
		}
	}
	return nil
}

func onlineUsers(online []panel.OnlineUser, traffic []panel.UserTraffic, minimum int64) map[int][]string {
	var totals map[int]int64
	if minimum > 0 {
		totals = make(map[int]int64, len(traffic))
		for _, t := range traffic {
			totals[t.UID] += t.Upload + t.Download
		}
	}
	data := make(map[int][]string)
	for _, device := range online {
		if totals[device.UID] >= minimum {
			data[device.UID] = append(data[device.UID], device.IP)
		}
	}
	return data
}

// Only an identity change requires rebuilding credentials. Trim common
// edges while collecting quota updates, keeping the sorted fast path.
func compareUserList(old, next []panel.UserInfo) (deleted, added, limits []panel.UserInfo) {
	type identity struct {
		uuid string
		id   int
	}
	key := func(u panel.UserInfo) identity { return identity{u.Uuid, u.Id} }
	check := func(a, b panel.UserInfo) {
		if a.SpeedLimit != b.SpeedLimit || a.DeviceLimit != b.DeviceLimit {
			limits = append(limits, b)
		}
	}
	for len(old) > 0 && len(next) > 0 && key(old[0]) == key(next[0]) {
		check(old[0], next[0])
		old, next = old[1:], next[1:]
	}
	for len(old) > 0 && len(next) > 0 && key(old[len(old)-1]) == key(next[len(next)-1]) {
		check(old[len(old)-1], next[len(next)-1])
		old, next = old[:len(old)-1], next[:len(next)-1]
	}
	if len(old) == 0 || len(next) == 0 {
		return append(deleted, old...), append(added, next...), limits
	}
	indices := make(map[identity]int, len(old))
	for i, u := range old {
		indices[key(u)] = i
	}
	for _, u := range next {
		k := key(u)
		if i, ok := indices[k]; ok {
			check(old[i], u)
			delete(indices, k)
		} else {
			added = append(added, u)
		}
	}
	for _, i := range indices {
		deleted = append(deleted, old[i])
	}
	return
}
