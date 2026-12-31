package panel

import "testing"

// InTag 与 inbound tag 一致时直接使用
func TestResolveInboundTagExact(t *testing.T) {
	tag, note, ok := resolveInboundTag("vless-in", []string{"direct-out", "vless-in"})
	if !ok || tag != "vless-in" || note != "" {
		t.Fatalf("got tag=%q note=%q ok=%v, want vless-in/\"\"/true", tag, note, ok)
	}
}

// 只有大小写不一致时容忍, 并使用实际注册的 tag
func TestResolveInboundTagCaseFold(t *testing.T) {
	tag, note, ok := resolveInboundTag("VLESS-IN", []string{"vless-in"})
	if !ok || tag != "vless-in" || note == "" {
		t.Fatalf("got tag=%q note=%q ok=%v, want vless-in/note/true", tag, note, ok)
	}
}

// 大小写折叠后仍有多个候选时不猜
func TestResolveInboundTagCaseFoldAmbiguous(t *testing.T) {
	_, _, ok := resolveInboundTag("vmess-in", []string{"VMESS-IN", "Vmess-In"})
	if ok {
		t.Fatal("ambiguous case-fold match should fail")
	}
}

// 没写 InTag 但只有一个 inbound 时自动使用
func TestResolveInboundTagSingleInbound(t *testing.T) {
	tag, note, ok := resolveInboundTag("", []string{"vmess-in"})
	if !ok || tag != "vmess-in" || note == "" {
		t.Fatalf("got tag=%q note=%q ok=%v, want vmess-in/note/true", tag, note, ok)
	}
}

// 没写 InTag 且有多个 inbound 时必须报错, 不能乱绑
func TestResolveInboundTagUnsetAmbiguous(t *testing.T) {
	_, _, ok := resolveInboundTag("", []string{"a-in", "b-in"})
	if ok {
		t.Fatal("unset InTag with multiple inbounds should fail")
	}
}

// 写错 InTag 时必须报错
func TestResolveInboundTagNotFound(t *testing.T) {
	_, _, ok := resolveInboundTag("trojan-in", []string{"a-in", "b-in"})
	if ok {
		t.Fatal("unknown InTag should fail")
	}
}

// 没有任何 inbound 时也不能匹配成功
func TestResolveInboundTagNoInbound(t *testing.T) {
	_, _, ok := resolveInboundTag("", nil)
	if ok {
		t.Fatal("no inbound should fail")
	}
}
