package config

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// StringSlice 支持 YAML 中解析单个字符串或字符串列表
type StringSlice []string

// UnmarshalYAML 自定义反序列化，兼容单个字符串与字符串数组
func (s *StringSlice) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		*s = []string{value.Value}
		return nil
	}
	if value.Kind == yaml.SequenceNode {
		var list []string
		if err := value.Decode(&list); err != nil {
			return err
		}
		*s = list
		return nil
	}
	return fmt.Errorf("line %d: cannot unmarshal %s into string slice", value.Line, value.ShortTag())
}

// MarshalYAML 自定义序列化，单元素输出字符串，多元素输出数组
func (s StringSlice) MarshalYAML() (interface{}, error) {
	if len(s) == 1 {
		return s[0], nil
	}
	return []string(s), nil
}

// Upstream 表示一条上游 DNS 服务（明文 DNS / DoT / DoH）。
// Proxy 为 nil 时直连；true 表示走全局/组 socks5；false 表示直连。
// 只有在全局或所在 group 配置了 socks5 时才允许设置 Proxy。
type Upstream struct {
	Addr  string `yaml:"addr"`
	URL   string `yaml:"url"`
	Proxy *bool  `yaml:"proxy"`
}

func (u Upstream) String() string {
	if u.URL != "" {
		return u.URL
	}
	return u.Addr
}

// UnmarshalYAML 支持两种写法：
//   - "1.1.1.1" 或 "https://dns.google/dns-query"
//   - {addr: "1.1.1.1", proxy: false} / {url: "https://...", proxy: true}
func (u *Upstream) UnmarshalYAML(value *yaml.Node) error {
	if value.Tag == "!!null" {
		*u = Upstream{}
		return nil
	}
	if value.Kind == yaml.AliasNode {
		return u.UnmarshalYAML(value.Alias)
	}
	if value.Kind == yaml.ScalarNode {
		u.Addr = value.Value
		return nil
	}
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: cannot unmarshal %s into upstream", value.Line, value.ShortTag())
	}
	var raw struct {
		Addr  string `yaml:"addr"`
		URL   string `yaml:"url"`
		Proxy *bool  `yaml:"proxy"`
	}
	if err := value.Decode(&raw); err != nil {
		return err
	}
	if raw.Addr == "" && raw.URL == "" {
		return fmt.Errorf("line %d: upstream requires addr or url", value.Line)
	}
	if raw.Addr != "" && raw.URL != "" {
		return fmt.Errorf("line %d: upstream cannot have both addr and url", value.Line)
	}
	u.Addr, u.URL, u.Proxy = raw.Addr, raw.URL, raw.Proxy
	return nil
}

// Upstreams 支持单个/多个 Upstream，也兼容旧的字符串列表写法。
type Upstreams []Upstream

func (us *Upstreams) UnmarshalYAML(value *yaml.Node) error {
	if value.Tag == "!!null" {
		*us = nil
		return nil
	}
	if value.Kind == yaml.AliasNode {
		return us.UnmarshalYAML(value.Alias)
	}
	switch value.Kind {
	case yaml.ScalarNode:
		*us = Upstreams{{Addr: value.Value}}
		return nil
	case yaml.MappingNode:
		var u Upstream
		if err := value.Decode(&u); err != nil {
			return err
		}
		*us = Upstreams{u}
		return nil
	case yaml.SequenceNode:
		var list []Upstream
		if err := value.Decode(&list); err != nil {
			return err
		}
		*us = list
		return nil
	default:
		return fmt.Errorf("line %d: cannot unmarshal %s into upstreams", value.Line, value.ShortTag())
	}
}

type Conf struct {
	HostsFiles []string               `yaml:"hosts_files"`
	Hosts      map[string]StringSlice `yaml:"hosts"`
	Cache      CacheConf              `yaml:"cache"`
	Global     GlobalConf             `yaml:"global"`

	Socks5 string `yaml:"socks5"` // 全局 socks5 代理；组内 socks5 可覆盖

	Groups        map[string]Group          `yaml:"groups"`
	DisableIPv6   bool                      `yaml:"disable_ipv6"`
	DisableQTypes []string                  `yaml:"disable_qtypes"`
	Redirectors   map[string]RedirectorConf `yaml:"redirectors"`

	Listen       string `yaml:"listen"`
	QueryTimeout int    `yaml:"query_timeout"` // 全局查询超时（秒）
	SSLCertFile  string `yaml:"ssl_cert_file"`
	SSLKeyFile   string `yaml:"ssl_key_file"`

	// 明文 HTTP DoH 端口（可选）。仅填端口号，ts-dns 固定绑 127.0.0.1:<端口>，
	// 供本机反向代理（如 nginx）终止 TLS 后转发 /dns-query 使用；ts-dns 通过
	// X-Forwarded-For / X-Forwarded-Proto 还原真实客户端地址与协议。
	// 留空(0)则不开启；主 listen 仍按原方式同时提供 udp/tcp/(https)doh。
	ListenDoHHTTP int `yaml:"listen_doh_http"`
}

// GlobalConf 兼容旧配置文件中的 global section
type GlobalConf struct {
	HTTPTimeout int `yaml:"http_timeout"`
	Timeout     int `yaml:"timeout"`
}

// CacheConf 配置文件中cache section对应的结构
type CacheConf struct {
	Size   int `yaml:"size"`
	MinTTL int `yaml:"min_ttl"`
	MaxTTL int `yaml:"max_ttl"`
}

// Group 配置文件中每个groups section对应的结构
type Group struct {
	DisableIPv6   bool     `yaml:"disable_ipv6"`
	DisableQTypes []string `yaml:"disable_qtypes"`
	ECS           string   `yaml:"ecs"`
	NoCookie      bool     `yaml:"no_cookie"`

	Rules         []string `yaml:"rules"`
	RulesFile     string   `yaml:"rules_file"`
	GFWListFile   string   `yaml:"gfwlist_file"`
	GFWListURL    string   `yaml:"gfwlist_url"`
	GFWListUpdate string   `yaml:"gfwlist_update"` // gfwlist_url 更新周期，支持 m/h/d（如 30m、1h、2d），默认 1h
	GFWListProxy  *bool    `yaml:"gfwlist_proxy"`  // 下载 gfwlist 是否走代理；nil 跟随全局/组 socks5，false 直连
	Fallback      bool     `yaml:"fallback"`

	Socks5 string `yaml:"socks5"`

	DNS    Upstreams `yaml:"dns"`
	DoT    Upstreams `yaml:"dot"`
	DoH    Upstreams `yaml:"doh"`
	Hijack []string  `yaml:"hijack"`

	FastestIP            bool `yaml:"fastest_ip"`
	TCPPingPort          int  `yaml:"tcp_ping_port"`
	FastestPingTimeoutMs int  `yaml:"fastest_ping_timeout_ms"`
	FastestPingMaxIPs    int  `yaml:"fastest_ping_max_ips"`

	IPSet    string `yaml:"ipset"`
	IPSet6   string `yaml:"ipset6"`
	IPSetTTL int    `yaml:"ipset_ttl"`

	Redirector string `yaml:"redirector"`
}

func (g Group) IsSetGFWList() bool {
	return g.GFWListFile != "" || g.GFWListURL != ""
}

func (g Group) IsEmptyRule() bool {
	return len(g.Rules) == 0 && g.RulesFile == "" && !g.IsSetGFWList()
}

// RedirectorConf 重定向器配置
type RedirectorConf struct {
	Type      string   `yaml:"type"`
	Rules     []string `yaml:"rules"`
	RulesFile string   `yaml:"rules_file"`
	DstGroup  string   `yaml:"dst_group"`
}
