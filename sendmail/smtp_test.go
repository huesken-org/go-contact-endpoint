package sendmail

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeSMTP is a minimal SMTP server for a single connection.
type fakeSMTP struct {
	implicitTLS bool
	startTLS    bool
	auth        bool
	// silentAfter is a command to which the server does not respond, "connect" to never respond.
	silentAfter string
	tlsConfig   *tls.Config

	commands []string
	data     string
	done     chan struct{}
}

// start returns the port of the server and the certificates it can be verified with.
func (f *fakeSMTP) start(t *testing.T) (string, *x509.CertPool) {
	// only used for its certificate, which is valid for 127.0.0.1
	certs := httptest.NewTLSServer(nil)
	t.Cleanup(certs.Close)
	f.tlsConfig = &tls.Config{Certificates: certs.TLS.Certificates}
	pool := x509.NewCertPool()
	pool.AddCert(certs.Certificate())

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	f.done = make(chan struct{})
	go func() {
		defer close(f.done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if f.implicitTLS {
			conn = tls.Server(conn, f.tlsConfig)
		}
		f.serve(conn)
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	return port, pool
}

func (f *fakeSMTP) serve(conn net.Conn) {
	r := bufio.NewReader(conn)
	if f.silentAfter == "connect" {
		_, _ = r.ReadString('\n') // returns when the client gives up
		return
	}
	fmt.Fprint(conn, "220 fake\r\n")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.ToUpper(strings.Fields(line)[0])
		f.commands = append(f.commands, command)
		if command == f.silentAfter {
			_, _ = r.ReadString('\n')
			return
		}
		switch command {
		case "EHLO":
			fmt.Fprint(conn, "250-fake\r\n") // the first line is no extension
			if f.startTLS {
				fmt.Fprint(conn, "250-STARTTLS\r\n")
			}
			if f.auth {
				fmt.Fprint(conn, "250-AUTH PLAIN\r\n")
			}
			fmt.Fprint(conn, "250 HELP\r\n")
		case "STARTTLS":
			fmt.Fprint(conn, "220 go\r\n")
			conn = tls.Server(conn, f.tlsConfig)
			r = bufio.NewReader(conn)
			f.startTLS = false
		case "AUTH":
			fmt.Fprint(conn, "235 ok\r\n")
		case "DATA":
			fmt.Fprint(conn, "354 go\r\n")
			for {
				line, err := r.ReadString('\n')
				if err != nil || line == ".\r\n" {
					break
				}
				f.data += line
			}
			fmt.Fprint(conn, "250 ok\r\n")
		case "QUIT":
			fmt.Fprint(conn, "221 bye\r\n")
			return
		default:
			fmt.Fprint(conn, "250 ok\r\n")
		}
	}
}

func TestSendMailConnections(t *testing.T) {
	tests := []struct {
		name     string
		server   fakeSMTP
		username string
		commands []string
	}{
		{"implicit tls with login", fakeSMTP{implicitTLS: true, auth: true}, "user", []string{"EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"}},
		{"starttls with login", fakeSMTP{startTLS: true, auth: true}, "user", []string{"EHLO", "STARTTLS", "EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"}},
		{"without login", fakeSMTP{}, "", []string{"EHLO", "MAIL", "RCPT", "DATA", "QUIT"}},
		{"unused login", fakeSMTP{auth: true}, "", []string{"EHLO", "MAIL", "RCPT", "DATA", "QUIT"}},
		{"no answer after the mail was accepted", fakeSMTP{silentAfter: "QUIT"}, "", []string{"EHLO", "MAIL", "RCPT", "DATA", "QUIT"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, pool := tt.server.start(t)
			sender := &RealMailSender{Timeout: time.Second, rootCAs: pool}
			if tt.server.implicitTLS {
				sender.implicitTLSPort = port
			}

			err := sender.SendMail("127.0.0.1", port, tt.username, "password", "from@a.example", "to@a.example", "", "Hello", "body")

			require.NoError(t, err)
			<-tt.server.done
			assert.Equal(t, tt.commands, tt.server.commands)
			assert.Contains(t, tt.server.data, "Subject: Hello")
		})
	}
}

func TestSendMailFailures(t *testing.T) {
	tests := []struct {
		name   string
		server fakeSMTP
		trust  bool
		err    string
	}{
		{"never answers", fakeSMTP{silentAfter: "connect"}, true, "i/o timeout"},
		{"stops answering", fakeSMTP{auth: true, silentAfter: "MAIL"}, true, "i/o timeout"},
		{"login not supported", fakeSMTP{}, true, "does not support a login"},
		{"untrusted certificate", fakeSMTP{startTLS: true, auth: true}, false, "certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, pool := tt.server.start(t)
			sender := &RealMailSender{Timeout: 200 * time.Millisecond}
			if tt.trust {
				sender.rootCAs = pool
			}

			start := time.Now()
			err := sender.SendMail("127.0.0.1", port, "user", "password", "from@a.example", "to@a.example", "", "Hello", "body")

			assert.ErrorContains(t, err, tt.err)
			assert.Less(t, time.Since(start), 2*time.Second)
			<-tt.server.done
			assert.NotContains(t, tt.server.commands, "DATA")
		})
	}
}
