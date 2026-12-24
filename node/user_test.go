package node

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
)

func TestPanelUserDiff(t *testing.T) {
	a := panel.UserInfo{Id: 1, Uuid: "one", SpeedLimit: 10}
	b := panel.UserInfo{Id: 2, Uuid: "two", SpeedLimit: 20}
	c := panel.UserInfo{Id: 3, Uuid: "three"}
	old := []panel.UserInfo{a, b, c}
	faster := b
	faster.SpeedLimit++
	other := a
	other.DeviceLimit++
	for _, tc := range []struct {
		name           string
		next, del, add []panel.UserInfo
	}{
		{"unchanged", old, nil, nil},
		{"other fields", []panel.UserInfo{other, b, c}, nil, nil},
		{"reordered", []panel.UserInfo{c, a, b}, nil, nil},
		{"speed change", []panel.UserInfo{a, faster, c}, nil, nil},
		{"delete middle", []panel.UserInfo{a, c}, []panel.UserInfo{b}, nil},
		{"append", append(slices.Clone(old), panel.UserInfo{Uuid: "four"}), nil, []panel.UserInfo{{Uuid: "four"}}},
		{"empty", nil, old, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			del, add, limits := compareUserList(old, tc.next)
			if (tc.name == "speed change" && !slices.Equal(limits, []panel.UserInfo{faster})) || (tc.name == "other fields" && !slices.Equal(limits, []panel.UserInfo{other})) {
				t.Fatalf("missing quota update %v", limits)
			}
			if !slices.Equal(del, tc.del) || !slices.Equal(add, tc.add) {
				t.Fatalf("deleted %v added %v", del, add)
			}
		})
	}
}

func BenchmarkPanelUserDiff(b *testing.B) {
	old := make([]panel.UserInfo, 5000)
	for i := range old {
		old[i] = panel.UserInfo{Id: i + 1, Uuid: fmt.Sprintf("c0ffee00-0000-4000-8000-%012d", i), SpeedLimit: 100}
	}
	for _, name := range []string{"same", "one", "reversed"} {
		next := slices.Clone(old)
		for i := range next {
			next[i].Uuid = strings.Clone(old[i].Uuid)
		}
		switch name {
		case "one":
			next[2500].SpeedLimit++
		case "reversed":
			slices.Reverse(next)
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				compareUserList(old, next)
			}
		})
	}
}
