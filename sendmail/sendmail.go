// Package sendmail wraps the smtp.SendMail function in
// an interface for testing and abstraction.
package sendmail

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

type MailSender interface {
	// SendMail sends a plain text mail. `replyTo` is optional.
	SendMail(host string, port string, username string, pasword string, from string, to string, replyTo string, subject string, msg string) error
}

type RealMailSender struct{}

func (s *RealMailSender) SendMail(host string, port string, username string, password string, from string, to string, replyTo string, subject string, msg string) error {
	addr := host
	if port != "" {
		addr = fmt.Sprintf("%s:%s", host, port)
	}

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

	return smtp.SendMail(
		addr,
		smtp.PlainAuth("", username, password, host),
		fromAddr.Address,
		[]string{toAddr.Address},
		content)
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
