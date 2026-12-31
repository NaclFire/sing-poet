package panel

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"

	"dario.cat/mergo"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/poet/api"
	"github.com/sagernet/sing-box/poet/api/sspanel"
	"github.com/sagernet/sing-box/poet/controller"

	SS "github.com/sagernet/sing-box/poet/shortcuts"
)

// Panel Structure
type Panel struct {
	access      sync.Mutex
	panelConfig *Config
	Running     bool
	//Service
	Nodes []controller.Controller
}

func NewPanel(panelConfig *Config) *Panel {
	p := &Panel{
		panelConfig: panelConfig,
		Running:     false,
	}
	return p
}

// resolveInboundTag 在已注册的 inbound tag 中定位节点配置的 InTag.
// 优先精确匹配; 大小写不一致时容忍并提示; InTag 为空且只有一个 inbound 时直接使用它.
// 返回实际使用的 tag、需要提示用户的说明、是否匹配成功.
func resolveInboundTag(inTag string, tags []string) (tag string, note string, ok bool) {
	if inTag != "" {
		for _, t := range tags {
			if t == inTag {
				return t, "", true
			}
		}
		var folded []string
		for _, t := range tags {
			if strings.EqualFold(t, inTag) {
				folded = append(folded, t)
			}
		}
		if len(folded) == 1 {
			return folded[0], fmt.Sprintf("配置的 InTag %q 与实际 inbound tag %q 大小写不一致", inTag, folded[0]), true
		}
		return "", "", false
	}

	// 只配置了一个 inbound 且没有指定 InTag 时, 直接使用它
	if len(tags) == 1 {
		return tags[0], fmt.Sprintf("未配置 InTag, 自动使用唯一的 inbound %q", tags[0]), true
	}
	return "", "", false
}

// Start the panel
func (p *Panel) Start() {

	p.access.Lock()
	defer p.access.Unlock()

	//暂存对象
	ss := SS.Singleton()

	ctx := context.Background()

	log := ss.Logger
	log.Info("\n\tStart the panel..")

	//node counter
	nodeCounter := 0

	// 启动时输出一次已注册的 inbound, 方便排查 InTag 写错/漏写
	inboundTags := ss.InboundTags()
	log.Info(fmt.Sprintf("registered inbounds: %v", inboundTags))

	// Load Nodes config
	for _, nodeConfig := range p.panelConfig.NodesConfig {
		if nodeConfig.ApiConfig == nil {
			log.Warn("node config missing ApiConfig, skip")
			continue
		}
		log.Info("processing NodeId: ", nodeConfig.ApiConfig.NodeID)

		//inbound
		var inbound *adapter.Inbound

		// 兼容两种写法: 节点级 InTag, 以及旧版写在 ApiConfig.InTag 里
		inTag := nodeConfig.InTag
		if inTag == "" {
			inTag = nodeConfig.ApiConfig.InTag
		}
		outTag := nodeConfig.OutTag

		tag, note, ok := resolveInboundTag(inTag, inboundTags)
		if !ok {
			log.Warn(fmt.Sprintf("node %d: unknown inbound with Tag: %q, available inbounds: %v",
				nodeConfig.ApiConfig.NodeID, inTag, inboundTags))
			continue
		}
		if note != "" {
			log.Warn(fmt.Sprintf("node %d: %s, use inbound tag %q", nodeConfig.ApiConfig.NodeID, note, tag))
		}
		inbound = ss.GetInoud(tag)
		if inbound == nil {
			log.Warn(fmt.Sprintf("node %d: unknown inbound with Tag: %q, available inbounds: %v",
				nodeConfig.ApiConfig.NodeID, tag, inboundTags))
			continue
		}
		// controller 按实际 inbound tag 注册, 否则路由时取不到用户计数器
		inTag = tag

		//panel webapi
		var apiClient api.API

		switch nodeConfig.PanelType {
		case "SSpanel":
			apiClient = sspanel.New(nodeConfig.ApiConfig)
		default:
			log.Panic("unsupport panel type: ", nodeConfig.PanelType)
			continue
		}

		// Register controller service
		controllerConfig := getDefaultControllerConfig()
		controllerConfig.PanelType = nodeConfig.PanelType

		if nodeConfig.ControllerConfig != nil {
			if err := mergo.Merge(controllerConfig, nodeConfig.ControllerConfig, mergo.WithOverride); err != nil {
				log.Panic("read Controller Config Failed!")
				continue
			}
		}
		controllerService := controller.New(ctx, *controllerConfig, inbound, apiClient, log)
		p.Nodes = append(p.Nodes, *controllerService)

		//set Contrl
		ss.SetContrl(controllerService, inTag, outTag)

		nodeCounter++
	}

	//empty node
	if nodeCounter == 0 {
		log.Panic(fmt.Sprintf("no Node with InTag found! available inbounds: %v, "+
			"please make sure \"InTag\" in panel config matches the inbound tag in sing-box config", inboundTags))
		os.Exit(1)
	}

	// Start all the nodes
	for _, node := range p.Nodes {
		err := node.Start()
		if err != nil {
			log.Panic("Panel Start fialed: ", err)
			os.Exit(1)
		}
	}

	p.Running = true
}

// Close the panel
func (p *Panel) Close() {
	p.access.Lock()
	defer p.access.Unlock()

	for _, node := range p.Nodes {
		node.Close()
	}

	p.Running = false
}
