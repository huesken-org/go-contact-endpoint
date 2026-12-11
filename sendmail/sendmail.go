// Package sendmail sends mails via SMTP, behind an interface for testing and abstraction.
package sendmail

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

type MailSender interface {
	// SendMail sends a plain text mail. `replyTo` is optional.
	SendMail(host string, port string, username string, pasword string, from string, to string, replyTo string, subject string, msg string) error
}

// defaultTimeout limits the time for sending a mail, from connecting to the server until it has accepted the mail.
const defaultTimeout = 30 * time.Second

// implicitTLSPort is the port on which servers expect TLS from the beginning, instead of STARTTLS.
const implicitTLSPort = "465"

// RealMailSender sends mails via SMTP. The zero value is ready to use.
type RealMailSender struct {
	// Timeout for sending a mail, defaultTimeout if 0.
	Timeout time.Duration

	// for tests, the defaults are used if empty
	implicitTLSPort string
	rootCAs         *x509.CertPool
}

func (s *RealMailSender) SendMail(host string, port string, username string, password string, from string, to string, replyTo string, subject string, msg string) error {
	fromAddr, err := mail.ParseAddress(from)
	if err != nil {
		return fmt.Errorf("invalid from address %q: %w", from, err)
	}
	toAddr, err := mail.ParseAddress(to)
	if err != nil {
		return fmt.Errorf("invalid to address %q: %w", to, err)
	}

	var replyToAddr *mail.Address
	if replyTo != "" {
		replyToAddr, err = mail.ParseAddress(replyTo)
		if err != nil {
			return fmt.Errorf("invalid reply-to address: %w", err)
		}
	}

	content, err := buildMessage(fromAddr, toAddr, replyToAddr, subject, msg, time.Now())
	if err != nil {
		return err
	}

	client, err := s.connect(host, port)
	if err != nil {
		return err
	}
	defer client.Close()

	// without a username, the server is used without a login
	if username != "" {
		if ok, _ := client.Extension("AUTH"); !ok {
			return errors.New("smtp server does not support a login")
		}
		// refuses to send the password over an unencrypted connection, except to localhost
		if err := client.Auth(smtp.PlainAuth("", username, password, host)); err != nil {
			return err
		}
	}

	if err := client.Mail(fromAddr.Address); err != nil {
		return err
	}
	if err := client.Rcpt(toAddr.Address); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(content); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// The server has accepted the mail, so problems from here on do not matter.
	_ = client.Quit()
	return nil
}

// connect connects to the server and encrypts the connection if possible.
// The timeout applies to everything that is done with the client.
func (s *RealMailSender) connect(host string, port string) (*smtp.Client, error) {
	deadline := time.Now().Add(cmp.Or(s.Timeout, defaultTimeout))
	dialer := &net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}

	tlsConfig := &tls.Config{ServerName: host, RootCAs: s.rootCAs}
	implicitTLS := port == cmp.Or(s.implicitTLSPort, implicitTLSPort)
	if implicitTLS {
		conn = tls.Client(conn, tlsConfig)
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if ok, _ := client.Extension("STARTTLS"); ok && !implicitTLS {
		if err := client.StartTLS(tlsConfig); err != nil {
			client.Close()
			return nil, err
		}
	}
	return client, nil
}

// buildMessage creates a complete plain text (UTF-8) mail, including its headers.
// `replyTo` may be nil.
func buildMessage(from *mail.Address, to *mail.Address, replyTo *mail.Address, subject string, msg string, date time.Time) ([]byte, error) {
	domain := from.Address[strings.LastIndex(from.Address, "@")+1:]

	var buf bytes.Buffer
	if replyTo != nil {
		fmt.Fprintf(&buf, "Reply-To: %s\r\n", replyTo)
	}
	for _, header := range [][2]string{
		{"From", from.String()},
		{"To", to.String()},
		{"Subject", mime.QEncoding.Encode("utf-8", subject)},
		{"Date", date.Format(time.RFC1123Z)},
		{"Message-ID", fmt.Sprintf("<%s@%s>", rand.Text(), domain)},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
	} {
		fmt.Fprintf(&buf, "%s: %s\r\n", header[0], header[1])
	}
	buf.WriteString("\r\n")

	body := quotedprintable.NewWriter(&buf)
	if _, err := body.Write([]byte(msg)); err != nil {
		return nil, err
	}
	if err := body.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
