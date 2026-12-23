package node

import (
	"github.com/InazumaV/V2bX/api/panel"
	log "github.com/sirupsen/logrus"
)

func (c *Controller) reportUserTrafficTask() (err error) {
	userTraffic, _ := c.server.GetUserTrafficSlice(c.tag, true)
	if len(userTraffic) > 0 {
		err = c.apiClient.ReportUserTraffic(userTraffic)
		if err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Info("Report user traffic failed")
		} else {
			log.WithField("tag", c.tag).Infof("Report %d users traffic", len(userTraffic))
			log.WithField("tag", c.tag).Debugf("User traffic: %+v", userTraffic)
		}
	}

	if onlineDevice, err := c.limiter.GetOnlineDevice(); err != nil {
		log.Print(err)
	} else if len(*onlineDevice) > 0 {
		// Only report user has traffic > 100kb to allow ping test
		reported := 0
		var nocountUID = make(map[int]struct{})
		for _, traffic := range userTraffic {
			total := traffic.Upload + traffic.Download
			if total < int64(c.Options.DeviceOnlineMinTraffic*1000) {
				nocountUID[traffic.UID] = struct{}{}
			}
		}
		data := make(map[int][]string)
		for _, online := range *onlineDevice {
			if _, ok := nocountUID[online.UID]; !ok {
				data[online.UID] = append(data[online.UID], online.IP)
				reported++
			}
		}
		if err = c.apiClient.ReportNodeOnlineUsers(&data); err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Info("Report online users failed")
		} else {
			log.WithField("tag", c.tag).Infof("Total %d online users, %d Reported", len(*onlineDevice), reported)
			log.WithField("tag", c.tag).Debugf("Online users: %+v", data)
		}
	}

	userTraffic = nil
	return nil
}

// The panel usually sends the same ordering and a few edits. Skip unchanged
// edges before indexing the middle. Only UUID and speed were part of the
// old identity; an unrelated metadata change must not disconnect a session.
func compareUserList(old, next []panel.UserInfo) (deleted, added []panel.UserInfo) {
	type identity struct {
		uuid  string
		speed int
	}
	key := func(u panel.UserInfo) identity { return identity{u.Uuid, u.SpeedLimit} }
	for len(old) > 0 && len(next) > 0 && key(old[0]) == key(next[0]) {
		old, next = old[1:], next[1:]
	}
	for len(old) > 0 && len(next) > 0 && key(old[len(old)-1]) == key(next[len(next)-1]) {
		old, next = old[:len(old)-1], next[:len(next)-1]
	}
	if len(old) == 0 || len(next) == 0 {
		return append(deleted, old...), append(added, next...)
	}
	indices := make(map[identity]int, len(old))
	for i, u := range old {
		indices[key(u)] = i
	}
	for _, u := range next {
		k := key(u)
		if _, ok := indices[k]; ok {
			delete(indices, k)
		} else {
			added = append(added, u)
		}
	}
	for _, i := range indices {
		deleted = append(deleted, old[i])
	}
	return deleted, added
}
