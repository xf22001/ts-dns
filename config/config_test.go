package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"gopkg.in/yaml.v3"
)

func TestConf_GlobalSocks5(t *testing.T) {
	var c Conf
	err := yaml.Unmarshal([]byte("socks5: \"127.0.0.1:1080\"\n"), &c)
	assert.Nil(t, err)
	assert.Equal(t, "127.0.0.1:1080", c.Socks5)
}

func TestGroup_GFWListProxy(t *testing.T) {
	var c Conf
	err := yaml.Unmarshal([]byte("groups:\n  g:\n    gfwlist_proxy: false\n"), &c)
	assert.Nil(t, err)
	assert.NotNil(t, c.Groups["g"].GFWListProxy)
	assert.False(t, *c.Groups["g"].GFWListProxy)
}

func TestStringSlice_UnmarshalYAML(t *testing.T) {
	type TestStruct struct {
		Values StringSlice `yaml:"values"`
	}

	t.Run("single string", func(t *testing.T) {
		raw := `values: "1.1.1.1"`
		var ts TestStruct
		err := yaml.Unmarshal([]byte(raw), &ts)
		assert.Nil(t, err)
		assert.Equal(t, StringSlice{"1.1.1.1"}, ts.Values)
	})

	t.Run("string slice", func(t *testing.T) {
		raw := `values: ["1.1.1.1", "2.2.2.2"]`
		var ts TestStruct
		err := yaml.Unmarshal([]byte(raw), &ts)
		assert.Nil(t, err)
		assert.Equal(t, StringSlice{"1.1.1.1", "2.2.2.2"}, ts.Values)
	})

	t.Run("invalid mapping node", func(t *testing.T) {
		raw := `values: { a: 1 }`
		var ts TestStruct
		err := yaml.Unmarshal([]byte(raw), &ts)
		assert.NotNil(t, err)
	})

	t.Run("invalid sequence item", func(t *testing.T) {
		raw := `values: [ { a: 1 } ]`
		var ts TestStruct
		err := yaml.Unmarshal([]byte(raw), &ts)
		assert.NotNil(t, err)
	})
}

func TestStringSlice_MarshalYAML(t *testing.T) {
	t.Run("single item marshals as scalar", func(t *testing.T) {
		s := StringSlice{"1.1.1.1"}
		val, err := s.MarshalYAML()
		assert.Nil(t, err)
		assert.Equal(t, "1.1.1.1", val)
	})

	t.Run("multiple items marshal as slice", func(t *testing.T) {
		s := StringSlice{"1.1.1.1", "2.2.2.2"}
		val, err := s.MarshalYAML()
		assert.Nil(t, err)
		assert.Equal(t, []string{"1.1.1.1", "2.2.2.2"}, val)
	})

	t.Run("empty slice", func(t *testing.T) {
		s := StringSlice{}
		val, err := s.MarshalYAML()
		assert.Nil(t, err)
		assert.Equal(t, []string{}, val)
	})
}

func TestUpstreams_UnmarshalYAML(t *testing.T) {
	t.Run("legacy string list", func(t *testing.T) {
		raw := `values: ["1.1.1.1", "2.2.2.2/tcp"]`
		var ts struct {
			Values Upstreams `yaml:"values"`
		}
		err := yaml.Unmarshal([]byte(raw), &ts)
		assert.Nil(t, err)
		assert.Equal(t, Upstreams{{Addr: "1.1.1.1"}, {Addr: "2.2.2.2/tcp"}}, ts.Values)
	})

	t.Run("single scalar", func(t *testing.T) {
		raw := `values: 1.1.1.1`
		var ts struct {
			Values Upstreams `yaml:"values"`
		}
		err := yaml.Unmarshal([]byte(raw), &ts)
		assert.Nil(t, err)
		assert.Equal(t, Upstreams{{Addr: "1.1.1.1"}}, ts.Values)
	})

	t.Run("structured list with proxy", func(t *testing.T) {
		raw := `values:
  - addr: 1.1.1.1
    proxy: false
  - addr: 2.2.2.2
  - url: https://dns.google/dns-query
    proxy: true`
		var ts struct {
			Values Upstreams `yaml:"values"`
		}
		err := yaml.Unmarshal([]byte(raw), &ts)
		assert.Nil(t, err)
		assert.Len(t, ts.Values, 3)
		assert.Equal(t, "1.1.1.1", ts.Values[0].String())
		assert.NotNil(t, ts.Values[0].Proxy)
		assert.False(t, *ts.Values[0].Proxy)
		assert.Nil(t, ts.Values[1].Proxy)
		assert.Equal(t, "https://dns.google/dns-query", ts.Values[2].String())
		assert.NotNil(t, ts.Values[2].Proxy)
		assert.True(t, *ts.Values[2].Proxy)
	})

	t.Run("single mapping", func(t *testing.T) {
		raw := `values: {url: "https://dns.google/dns-query", proxy: false}`
		var ts struct {
			Values Upstreams `yaml:"values"`
		}
		err := yaml.Unmarshal([]byte(raw), &ts)
		assert.Nil(t, err)
		assert.Len(t, ts.Values, 1)
		assert.Equal(t, "https://dns.google/dns-query", ts.Values[0].String())
		assert.False(t, *ts.Values[0].Proxy)
	})

	t.Run("invalid mapping", func(t *testing.T) {
		raw := `values: {foo: bar}`
		var ts struct {
			Values Upstreams `yaml:"values"`
		}
		err := yaml.Unmarshal([]byte(raw), &ts)
		assert.NotNil(t, err)
	})

	t.Run("both addr and url", func(t *testing.T) {
		raw := `values: {addr: 1.1.1.1, url: "https://dns.google/dns-query"}`
		var ts struct {
			Values Upstreams `yaml:"values"`
		}
		err := yaml.Unmarshal([]byte(raw), &ts)
		assert.NotNil(t, err)
	})

	t.Run("null", func(t *testing.T) {
		raw := `values:`
		var ts struct {
			Values Upstreams `yaml:"values"`
		}
		err := yaml.Unmarshal([]byte(raw), &ts)
		assert.Nil(t, err)
		assert.Nil(t, ts.Values)
	})

	t.Run("alias", func(t *testing.T) {
		raw := `up: &u {addr: 1.1.1.1, proxy: false}
values: [*u]`
		var ts struct {
			Up     Upstream  `yaml:"up"`
			Values Upstreams `yaml:"values"`
		}
		err := yaml.Unmarshal([]byte(raw), &ts)
		assert.Nil(t, err)
		assert.Equal(t, "1.1.1.1", ts.Up.String())
		assert.Len(t, ts.Values, 1)
		assert.Equal(t, "1.1.1.1", ts.Values[0].String())
		assert.NotNil(t, ts.Values[0].Proxy)
		assert.False(t, *ts.Values[0].Proxy)
	})
}
