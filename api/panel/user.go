package panel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/vmihailenco/msgpack/v5"
)

type OnlineUser struct {
	UID int
	IP  string
}

type UserInfo struct {
	Id          int    `json:"id" msgpack:"id"`
	Uuid        string `json:"uuid" msgpack:"uuid"`
	SpeedLimit  int    `json:"speed_limit" msgpack:"speed_limit"`
	DeviceLimit int    `json:"device_limit" msgpack:"device_limit"`
	AliveIP     int    `json:"alive_ip" msgpack:"alive_ip"`
}

type UserListBody struct {
	Users []UserInfo `json:"users" msgpack:"users"`
}

type AliveMap struct {
	Alive map[int]int `json:"alive"`
}

// Reserve the previous snapshot size only after seeing an array. Pre-filling
// the outer struct would make a missing field indistinguishable from [].
type snapshotArray struct {
	hint  int
	users []UserInfo
}

func (a *snapshotArray) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	if d.PeekKind() != '[' {
		return errors.New("expected users array")
	}
	a.users = make([]UserInfo, 0, a.hint)
	return json.UnmarshalDecode(d, &a.users)
}

// GetUserList returns nil for 304 and a non-nil, possibly empty, slice for
// a complete snapshot. Only the controller knows when it has been applied.
func (c *Client) GetUserList() ([]UserInfo, error) {
	const path = "/api/v1/server/UniProxy/user"
	r, err := c.client.R().SetContext(c.poll).
		SetHeader("If-None-Match", c.userEtag).
		SetHeader("X-Response-Format", "msgpack").
		SetDoNotParseResponse(true).Get(path)
	if r == nil || r.RawResponse == nil {
		return nil, errors.New("missing user list response")
	}
	defer r.RawResponse.Body.Close()
	if err != nil {
		return nil, redactVisitError(err)
	}
	if r.StatusCode() == http.StatusNotModified {
		return nil, nil
	}
	if r.StatusCode() != http.StatusOK {
		return nil, fmt.Errorf("user list returned HTTP %d", r.StatusCode())
	}
	var list UserListBody
	if strings.Contains(r.Header().Get("Content-Type"), "application/x-msgpack") {
		dec := msgpack.NewDecoder(r.RawResponse.Body)
		err = dec.Decode(&list)
		if err == nil {
			if _, tail := dec.PeekCode(); tail != io.EOF {
				return nil, errors.New("invalid trailing MessagePack data")
			}
		}
	} else {
		// Decode the complete object once. An array followed by a truncated
		// response is not an authoritative account update.
		var response struct {
			Users snapshotArray `json:"users"`
		}
		response.Users.hint = min(c.lastUserCount+c.lastUserCount/20, 100000)
		err = json.UnmarshalRead(r.RawResponse.Body, &response)
		list.Users = response.Users.users
	}
	if err != nil {
		return nil, fmt.Errorf("decode user list: %w", err)
	}
	if list.Users == nil {
		return nil, errors.New("missing users array")
	}
	for i, u := range list.Users {
		if u.Id <= 0 || u.Uuid == "" || u.DeviceLimit < 0 || u.SpeedLimit < 0 || u.AliveIP < 0 {
			return nil, fmt.Errorf("invalid panel user at index %d", i)
		}
	}
	c.lastUserCount = len(list.Users)
	c.pendingUserEtag = r.Header().Get("ETag")
	return list.Users, nil
}

func (c *Client) ConfirmUsers() { c.userEtag = c.pendingUserEtag }

func (c *Client) GetUserAlive() (map[int]int, error) {
	r, err := c.client.R().SetContext(c.poll).Get("/api/v1/server/UniProxy/alivelist")
	if err != nil {
		return nil, redactVisitError(err)
	}
	if r.StatusCode() != http.StatusOK {
		return nil, fmt.Errorf("alivelist returned HTTP %d", r.StatusCode())
	}
	var list AliveMap
	if err = json.Unmarshal(r.Body(), &list); err != nil {
		return nil, fmt.Errorf("decode alive list: %w", err)
	}
	if list.Alive == nil {
		return nil, errors.New("missing alive map")
	}
	for id, n := range list.Alive {
		if id <= 0 || n < 0 {
			return nil, errors.New("invalid alive entry")
		}
	}
	return list.Alive, nil
}

type UserTraffic struct {
	UID      int
	Upload   int64
	Download int64
}

// Freeze both the ID and the body. UniProxy/reportOnce checks the exact
// bytes of a retry, including JSON object ordering.
type ReportBatch struct {
	ID   string
	Body []byte
}

func NewReportBatch(payload any) (ReportBatch, error) {
	var id [16]byte
	rand.Read(id[:])
	body, err := json.Marshal(payload)
	if err != nil {
		return ReportBatch{}, err
	}
	return ReportBatch{ID: hex.EncodeToString(id[:]), Body: body}, nil
}

func (c *Client) ReportTrafficBatch(batch ReportBatch) error {
	return c.ReportTrafficContext(c.poll, batch)
}

func (c *Client) ReportTrafficContext(ctx context.Context, batch ReportBatch) error {
	// Retries are owned by the controller, not by Resty's transport.
	r, err := c.client.Clone().SetRetryCount(0).R().SetContext(ctx).SetHeader("Content-Type", "application/json").
		SetHeader("X-Report-ID", batch.ID).SetBody(batch.Body).Post("/api/v1/server/UniProxy/push")
	if err != nil {
		return redactVisitError(err)
	}
	var ack struct {
		Data bool `json:"data"`
	}
	if r.StatusCode() != http.StatusOK || json.Unmarshal(r.Body(), &ack) != nil || !ack.Data {
		return fmt.Errorf("traffic batch unconfirmed (HTTP %d)", r.StatusCode())
	}
	return nil
}

func (c *Client) ReportUserTraffic(users []UserTraffic) error {
	data := make(map[int][2]int64, len(users))
	for _, u := range users {
		n := data[u.UID]
		data[u.UID] = [2]int64{n[0] + u.Upload, n[1] + u.Download}
	}
	batch, err := NewReportBatch(data)
	if err != nil {
		return err
	}
	return c.ReportTrafficBatch(batch)
}

func (c *Client) ReportNodeOnlineUsers(data *map[int][]string) error {
	r, err := c.client.R().SetContext(c.poll).SetBody(data).Post("/api/v1/server/UniProxy/alive")
	if err != nil {
		return redactVisitError(err)
	}
	var ack struct {
		Data bool `json:"data"`
	}
	if r.StatusCode() != http.StatusOK || json.Unmarshal(r.Body(), &ack) != nil || !ack.Data {
		return fmt.Errorf("online users unconfirmed (HTTP %d)", r.StatusCode())
	}
	return nil
}
