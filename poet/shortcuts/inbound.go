package shortcuts

import (
	"sort"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/poet/controller"
)

func (ss *singleton) SetInboud(in *adapter.Inbound, tag string) {
	// ins := *in
	// tags := ins.Tag()
	ss.Inbounds[tag] = in
}

func (ss *singleton) GetInoud(tag string) *adapter.Inbound {
	if in, ok := ss.Inbounds[tag]; ok {
		return in
	}
	return nil
}

// InboundTags 返回已注册的所有 inbound tag, 用于启动失败时提示可用配置
func (ss *singleton) InboundTags() []string {
	tags := make([]string, 0, len(ss.Inbounds))
	for tag := range ss.Inbounds {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	return tags
}

func (ss *singleton) SetContrl(ct *controller.Controller, inTag string, outTag string) {
	ss.InContrls[inTag] = ct
	ss.OutContrls[outTag] = ct
}

func (ss *singleton) GetContrlWithInTag(inTag string) *controller.Controller {
	if ct, ok := ss.InContrls[inTag]; ok {
		return ct
	}
	return nil
}
func (ss *singleton) GetContrlWithOutTag(outTag string) *controller.Controller {
	if ct, ok := ss.OutContrls[outTag]; ok {
		return ct
	}
	return nil
}
