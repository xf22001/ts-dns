package outbound

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

type countingDialer struct {
	called int
}

func (d *countingDialer) Dial(network, addr string) (net.Conn, error) {
	d.called++
	return net.Dial(network, addr)
}

func TestGrabGFWListUsesProxy(t *testing.T) {
	content := "[AutoProxy 0.2.9]\n||example.com\n"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(content))))
	}))
	defer server.Close()

	dialer := &countingDialer{}
	g := &groupImpl{gfwListURL: server.URL, gfwListProxy: dialer}
	got := g.grabGFWList(context.Background())
	assert.Equal(t, content, string(got))
	assert.Greater(t, dialer.called, 0)
}
