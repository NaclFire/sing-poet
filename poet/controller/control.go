package controller

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/poet/api"
)

// maxEmptyUserListTolerance 面板连续返回空用户列表的容忍次数.
// 面板抖动/主从切换时可能返回一次空列表, 连续多次都为空才认为面板确实没有任何用户.
const maxEmptyUserListTolerance = 3

func (c *Controller) syncUserList() error {
	//get list
	userInfo, err := c.apiClient.GetUserList()
	if err != nil {
		//api.UserNotModified
		if err.Error() == api.UserNotModified {
			// 面板返回 304 说明用户列表与上次一致(ETag 只缓存非空列表), 复位空列表计数
			c.emptyUserListCount = 0
			c.log("GetUserList: 304 UserNotModified", "info")
			return nil
		}

		return err
	}

	if userInfo == nil {
		return errors.New("panel returned nil user list")
	}

	// 空列表保护: 旧列表非空时, 面板返回空列表视为异常.
	// 面板抖动/主从切换时可能返回一次空列表, 直接采信会把整个节点的用户清掉,
	// 而且恢复后本地 usersMap 与 author 会脱节, 节点就再也拉不到用户了.
	if len(*userInfo) == 0 && len(c.usersMap) > 0 {
		c.emptyUserListCount++
		if c.emptyUserListCount < maxEmptyUserListTolerance {
			return fmt.Errorf("panel returned empty user list, keep %d local users (retry %d/%d)",
				len(c.usersMap), c.emptyUserListCount, maxEmptyUserListTolerance)
		}
		c.log(fmt.Sprintf("panel returned empty user list %d times, accept it and clear %d local users",
			c.emptyUserListCount, len(c.usersMap)), "warn")
	} else if len(*userInfo) > 0 {
		c.emptyUserListCount = 0
	}

	//获得 更新两张 用户map表
	added, deleted, updated := c.compareUsersMapReDeleted(&c.usersMap, userInfo)
	adLen, deLen := len(added), len(deleted)
	c.log(fmt.Sprintf("Sync Users added: %d deleted: %d updated: %d", adLen, deLen, updated), "info")

	// 面板没有任何变化时也要对账: author 可能因为历史 bug 或异常退出与 usersMap 脱节,
	// 只靠 diff 判断会让节点永远停留在"用户表为空"的状态.
	if adLen == 0 && deLen == 0 && updated == 0 {
		if !c.reconcileAuthenticator() {
			return nil
		}
		c.log("users not changed but authenticator is out of sync, refresh inbound users", "warn")
	}

	if deLen > 0 {
		for hash := range deleted {
			c.log(fmt.Sprintf("DeleteUser: %s", hash), "debug")
			err := c.author.DelUser(hash)
			if err != nil {
				c.log(fmt.Sprintf("failed deleteUser: %s %v", hash, err.Error()), "error")
				//return err
			}
		}
	}
	if adLen > 0 {
		var uid int
		for hash := range added {
			if user, ok := c.usersMap[hash]; ok {
				uid = user.UID
			} else {
				c.log(fmt.Sprintf("usersMap none hash: %s", hash), "error")
				continue
			}

			// c.log(fmt.Sprintf("AddUser: %s UID: %d", hash, uid), "debug")
			err := c.author.AddUser(hash, uid)
			if err != nil {
				c.log(fmt.Sprintf("failed addUser: %s %v", hash, err.Error()), "error")
				//return err
			}
		}
	}

	// update inbound server userList
	// 1. 检查是否实现 UserRefresher 接口
	in := *c.inbound
	refresher, ok := in.(adapter.PInbound)
	if !ok {
		c.log(fmt.Sprintf("unsupported node type: %s", c.nodeInfo.NodeType), "error")
		return errors.New("inbound type does not support user refresh")
	}

	// // 2. 构建适合该类型的用户数据
	// users, err := c.BuildUsers(c.nodeInfo, userInfo)
	// if err != nil {
	// 	c.log(fmt.Sprintf("Failed to build users for node type %s, error: %v", c.nodeInfo.NodeType, err), "error")
	// 	return err
	// }

	// 3. 刷新用户
	if err := refresher.RefreshUsers(userInfo, c.nodeInfo); err != nil {
		c.log(fmt.Sprintf("Failed to refresh users for node type %s, error: %v", c.nodeInfo.NodeType, err), "error")
		return err
	}

	c.log(fmt.Sprintf("final UsersMap: %d \tuserInfo: %d ", len(c.usersMap), len(*userInfo)), "info")
	return nil
}

// 记录流量
func (c *Controller) LoadOrCreateUserCounter(ctx context.Context, metadata adapter.InboundContext) (send, recv *atomic.Int64, err error) {
	//每次 goroutine 会预先生成用户Map 以及 author.users

	hash := metadata.User
	meter, found := c.author.users.Load(hash)
	if !found {
		return nil, nil, fmt.Errorf("hash:%s is not in user map", hash)
	}

	user := meter.(*User)
	//add IP
	user.AddIP(metadata.Source.AddrString())

	//pointer
	sendPtr, recvPtr := user.GetTrafficPointer()
	return sendPtr, recvPtr, nil
}

// 返回需要添加/删除的 hash map, 以及信息发生变化(密码/uuid/限速等)的用户数
func (c *Controller) compareUsersMapReDeleted(old *map[string]*api.UserInfo, new *[]api.UserInfo) (added, deleted map[string]int, updated int) {
	olen := len(*old)
	nlen := len(*new)
	if olen == 0 && nlen == 0 {
		return nil, nil, 0
	}

	// fmt.Printf("compare olen:%d nlen:%d\n", olen, nlen)

	deleted = make(map[string]int)
	oldMap := *old
	for hash := range oldMap {
		deleted[hash] = 1
	}

	//新用户列表 空, 删除全部
	if nlen == 0 {
		// fmt.Printf("compare nlen=0 deleted:%d\n", len(deleted))
		// 注意: 必须同时清掉本地 usersMap, 否则面板恢复成原来的用户列表后,
		// 会被判定为"没有任何变化"而跳过 RefreshUsers, 节点将永远停留在空用户表.
		for hash := range oldMap {
			delete(oldMap, hash)
		}
		return nil, deleted, 0
	}

	//循环新用户列表
	added = make(map[string]int)
	for _, user := range *new {
		// 1. slice元素是数组元素引用,取址后都是同一块内存
		// 2. for range默认取地址,多个迭代变量指向同一内存
		// 3. 应该在遍历时进行值拷贝,使每个迭代变量隔离
		// Go语言中的切片遍历需要注意这一点,以避免修改都作用在同一内存上的问题

		hash := c.buildUserHash(&user)
		// fmt.Printf("compare user hash:%s\n", hash)

		oldUser, ok := oldMap[hash]
		if !ok {
			// 不存在key
			added[hash] = 1
			u := user //赋值之前 进行值拷贝
			oldMap[hash] = &u
			// fmt.Printf("compare added hash: %s\n", hash)
			continue
		}

		// 存在key
		delete(deleted, hash)
		// fmt.Printf("compare hash exists deleted: %s\n", hash)

		// hash 只由 UID 生成, 密码/uuid/限速/设备数变化时 hash 不变,
		// 需要单独比较内容, 否则面板上的用户信息变更永远同步不到节点
		if !sameUserInfo(oldUser, &user) {
			updated++
		}
		u := user //赋值之前 进行值拷贝
		oldMap[hash] = &u
	}

	//删除 多余的kv
	if len(deleted) > 0 {
		// fmt.Printf("compare len(deleted)>0 deleted:%d\n", len(deleted))
		for hash := range deleted {
			delete(oldMap, hash)
			// fmt.Printf("compare deleted hash: %s\n", hash)
		}
	}

	return added, deleted, updated
}

// sameUserInfo 比较会影响节点认证与限速的用户信息.
// 不比较 DeviceLimit: 它由面板每次返回的 alive_ip 推算, 会随着上报抖动,
// 用它触发刷新会造成不必要的用户表重建.
func sameUserInfo(oldUser, newUser *api.UserInfo) bool {
	return oldUser.UID == newUser.UID &&
		oldUser.Email == newUser.Email &&
		oldUser.UUID == newUser.UUID &&
		oldUser.Passwd == newUser.Passwd &&
		oldUser.Port == newUser.Port &&
		oldUser.AlterID == newUser.AlterID &&
		oldUser.Flow == newUser.Flow &&
		oldUser.Method == newUser.Method &&
		oldUser.SpeedLimit == newUser.SpeedLimit
}

// reconcileAuthenticator 用 usersMap 对账 author 中的用户表,
// 修复两者不一致(例如历史 bug 导致 author 被清空但 usersMap 还有数据)的情况.
// 返回值表示是否做了修复.
func (c *Controller) reconcileAuthenticator() bool {
	repaired := false

	// usersMap 中的用户必须存在于 author
	for hash, user := range c.usersMap {
		if _, found := c.author.users.Load(hash); found {
			continue
		}
		if err := c.author.AddUser(hash, user.UID); err != nil {
			c.log(fmt.Sprintf("reconcile addUser: %s %v", hash, err.Error()), "error")
			continue
		}
		c.log(fmt.Sprintf("reconcile addUser: %s UID: %d", hash, user.UID), "warn")
		repaired = true
	}

	// author 中不在 usersMap 里的用户需要删除
	c.author.users.Range(func(key, value any) bool {
		hash, ok := key.(string)
		if !ok {
			return true
		}
		if _, found := c.usersMap[hash]; found {
			return true
		}
		if err := c.author.DelUser(hash); err != nil {
			c.log(fmt.Sprintf("reconcile deleteUser: %s %v", hash, err.Error()), "error")
			return true
		}
		c.log(fmt.Sprintf("reconcile deleteUser: %s", hash), "warn")
		repaired = true
		return true
	})

	return repaired
}
