package outbound

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wolf-joe/ts-dns/config"
	"golang.org/x/net/proxy"
)

func TestUpstreamProxy(t *testing.T) {
	group := proxy.Direct
	tr := true
	f := false
	t.Run("unset is direct", func(t *testing.T) {
		d, err := upstreamProxy(group, "g", config.Upstream{Addr: "1.1.1.1"})
		assert.Nil(t, err)
		assert.Nil(t, d)
	})
	t.Run("unset is direct without socks5", func(t *testing.T) {
		d, err := upstreamProxy(nil, "g", config.Upstream{Addr: "1.1.1.1"})
		assert.Nil(t, err)
		assert.Nil(t, d)
	})
	t.Run("force proxy", func(t *testing.T) {
		d, err := upstreamProxy(group, "g", config.Upstream{Addr: "1.1.1.1", Proxy: &tr})
		assert.Nil(t, err)
		assert.Equal(t, group, d)
	})
	t.Run("force proxy without socks5", func(t *testing.T) {
		_, err := upstreamProxy(nil, "g", config.Upstream{Addr: "1.1.1.1", Proxy: &tr})
		assert.NotNil(t, err)
	})
	t.Run("force direct", func(t *testing.T) {
		d, err := upstreamProxy(group, "g", config.Upstream{Addr: "1.1.1.1", Proxy: &f})
		assert.Nil(t, err)
		assert.Nil(t, d)
	})
	t.Run("force direct without socks5", func(t *testing.T) {
		_, err := upstreamProxy(nil, "g", config.Upstream{Addr: "1.1.1.1", Proxy: &f})
		assert.NotNil(t, err)
	})
}

func TestBuildGroups_UpstreamProxy(t *testing.T) {
	tr := true
	f := false
	t.Run("force direct with socks5", func(t *testing.T) {
		_, err := BuildGroups(config.Conf{Groups: map[string]config.Group{
			"g": {
				Socks5: "127.0.0.1:9",
				DNS:    config.Upstreams{{Addr: "223.5.5.5", Proxy: &f}},
				DoH:    config.Upstreams{{URL: "https://dns.google/dns-query", Proxy: &f}},
			},
		}})
		assert.Nil(t, err)
	})
	t.Run("force proxy without socks5", func(t *testing.T) {
		_, err := BuildGroups(config.Conf{Groups: map[string]config.Group{
			"g": {DNS: config.Upstreams{{Addr: "223.5.5.5", Proxy: &tr}}},
		}})
		assert.NotNil(t, err)
	})
	t.Run("force direct without socks5", func(t *testing.T) {
		_, err := BuildGroups(config.Conf{Groups: map[string]config.Group{
			"g": {DNS: config.Upstreams{{Addr: "223.5.5.5", Proxy: &f}}},
		}})
		assert.NotNil(t, err)
	})
	t.Run("global socks5 force proxy", func(t *testing.T) {
		_, err := BuildGroups(config.Conf{
			Socks5: "127.0.0.1:9",
			Groups: map[string]config.Group{
				"g": {DNS: config.Upstreams{{Addr: "223.5.5.5", Proxy: &tr}}},
			},
		})
		assert.Nil(t, err)
	})
	t.Run("global socks5 force direct", func(t *testing.T) {
		_, err := BuildGroups(config.Conf{
			Socks5: "127.0.0.1:9",
			Groups: map[string]config.Group{
				"g": {DNS: config.Upstreams{{Addr: "223.5.5.5", Proxy: &f}}},
			},
		})
		assert.Nil(t, err)
	})
	t.Run("global socks5 unset is direct", func(t *testing.T) {
		_, err := BuildGroups(config.Conf{
			Socks5: "127.0.0.1:9",
			Groups: map[string]config.Group{
				"g": {DNS: config.Upstreams{{Addr: "223.5.5.5"}}},
			},
		})
		assert.Nil(t, err)
	})
	t.Run("group overrides global", func(t *testing.T) {
		_, err := BuildGroups(config.Conf{
			Socks5: "127.0.0.1:9",
			Groups: map[string]config.Group{
				"g": {Socks5: "127.0.0.1:10", DNS: config.Upstreams{{Addr: "223.5.5.5", Proxy: &tr}}},
			},
		})
		assert.Nil(t, err)
	})
	t.Run("gfwlist_proxy true without socks5", func(t *testing.T) {
		_, err := BuildGroups(config.Conf{Groups: map[string]config.Group{
			"g": {GFWListProxy: &tr},
		}})
		assert.NotNil(t, err)
	})
	t.Run("gfwlist_proxy true with global", func(t *testing.T) {
		_, err := BuildGroups(config.Conf{
			Socks5: "127.0.0.1:9",
			Groups: map[string]config.Group{"g": {GFWListProxy: &tr}},
		})
		assert.Nil(t, err)
	})
	t.Run("gfwlist_proxy false without socks5", func(t *testing.T) {
		_, err := BuildGroups(config.Conf{Groups: map[string]config.Group{
			"g": {GFWListProxy: &f},
		}})
		assert.Nil(t, err)
	})
}
