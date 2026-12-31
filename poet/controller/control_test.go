package controller

import (
	"testing"

	"github.com/sagernet/sing-box/poet/api"
)

func testUsers(count int) []api.UserInfo {
	users := make([]api.UserInfo, count)
	for i := 0; i < count; i++ {
		users[i] = api.UserInfo{
			UID:    i + 1,
			Passwd: "passwd",
		}
	}
	return users
}

// 面板返回空列表后必须清空本地 usersMap,
// 否则面板恢复成原来的用户列表时会被判定为"没有变化", 节点永远停留在空用户表.
func TestCompareUsersMapEmptyThenRestore(t *testing.T) {
	c := &Controller{
		panelType: "SSpanel",
		usersMap:  make(map[string]*api.UserInfo),
	}

	users := testUsers(3)
	added, deleted, updated := c.compareUsersMapReDeleted(&c.usersMap, &users)
	if len(added) != 3 || len(deleted) != 0 || updated != 0 {
		t.Fatalf("first sync: added=%d deleted=%d updated=%d, want 3/0/0", len(added), len(deleted), updated)
	}
	if len(c.usersMap) != 3 {
		t.Fatalf("usersMap=%d, want 3", len(c.usersMap))
	}

	empty := []api.UserInfo{}
	added, deleted, updated = c.compareUsersMapReDeleted(&c.usersMap, &empty)
	if len(added) != 0 || len(deleted) != 3 || updated != 0 {
		t.Fatalf("empty sync: added=%d deleted=%d updated=%d, want 0/3/0", len(added), len(deleted), updated)
	}
	if len(c.usersMap) != 0 {
		t.Fatalf("usersMap=%d after empty sync, want 0", len(c.usersMap))
	}

	added, deleted, updated = c.compareUsersMapReDeleted(&c.usersMap, &users)
	if len(added) != 3 || len(deleted) != 0 || updated != 0 {
		t.Fatalf("restore sync: added=%d deleted=%d updated=%d, want 3/0/0", len(added), len(deleted), updated)
	}
}

// hash 只由 UID 生成, 用户信息变化必须能识别出来并更新本地副本
func TestCompareUsersMapDetectsUpdatedUser(t *testing.T) {
	c := &Controller{
		panelType: "SSpanel",
		usersMap:  make(map[string]*api.UserInfo),
	}

	users := testUsers(2)
	c.compareUsersMapReDeleted(&c.usersMap, &users)

	changed := testUsers(2)
	changed[1].Passwd = "new-passwd"
	added, deleted, updated := c.compareUsersMapReDeleted(&c.usersMap, &changed)
	if len(added) != 0 || len(deleted) != 0 || updated != 1 {
		t.Fatalf("updated sync: added=%d deleted=%d updated=%d, want 0/0/1", len(added), len(deleted), updated)
	}
	if stored := c.usersMap["u2"]; stored == nil || stored.Passwd != "new-passwd" {
		t.Fatalf("usersMap not updated: %+v", stored)
	}

	// 完全一致时不应产生任何差异
	added, deleted, updated = c.compareUsersMapReDeleted(&c.usersMap, &changed)
	if len(added) != 0 || len(deleted) != 0 || updated != 0 {
		t.Fatalf("stable sync: added=%d deleted=%d updated=%d, want 0/0/0", len(added), len(deleted), updated)
	}
}

// 空列表与空缓存都不应产生差异, 避免启动阶段误判
func TestCompareUsersMapBothEmpty(t *testing.T) {
	c := &Controller{
		panelType: "SSpanel",
		usersMap:  make(map[string]*api.UserInfo),
	}

	empty := []api.UserInfo{}
	added, deleted, updated := c.compareUsersMapReDeleted(&c.usersMap, &empty)
	if added != nil || deleted != nil || updated != 0 {
		t.Fatalf("both empty: added=%v deleted=%v updated=%d, want nil/nil/0", added, deleted, updated)
	}
}
