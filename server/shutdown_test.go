package server

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// blockingSender blocks until it is released.
type blockingSender struct {
	recordingSender
	started, release chan struct{}
}

func (s *blockingSender) SendMail(host, port, username, password, from, to, replyTo, subject, msg string) error {
	close(s.started)
	<-s.release
	return s.recordingSender.SendMail(host, port, username, password, from, to, replyTo, subject, msg)
}

func TestShutdownWaitsForRunningSubmissions(t *testing.T) {
	sender := &blockingSender{started: make(chan struct{}), release: make(chan struct{})}
	cfg := createTestConfig()
	cfg.Endpoints[0].Host = ""
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stopped := make(chan error, 1)
	go func() { stopped <- serve(ctx, &http.Server{Handler: newHandler(cfg, sender)}, listener) }()

	// submit a message, which is being sent when the server is stopped
	target := "http://" + listener.Addr().String() + "/contact"
	location := make(chan string, 1)
	go func() {
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.PostForm(target, url.Values{"name": {"Jane"}})
		if err != nil {
			location <- err.Error()
			return
		}
		resp.Body.Close()
		location <- resp.Header.Get("Location")
	}()
	<-sender.started
	cancel()

	select {
	case <-stopped:
		t.Fatal("stopped while a message was being sent")
	case <-time.After(200 * time.Millisecond):
	}
	_, err = net.Dial("tcp", listener.Addr().String())
	assert.Error(t, err, "new connections are refused")

	close(sender.release)
	assert.Equal(t, success, <-location)
	assert.NoError(t, <-stopped)
	assert.Len(t, sender.mails, 1)
}
