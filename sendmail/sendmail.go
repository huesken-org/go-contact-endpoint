// Package sendmail wraps the smtp.SendMail function in
// an interface for testing and abstraction.
package sendmail

import (
	"fmt"
	"net/smtp"
)

type MailSender interface {
	SendMail(host string, port string, username string, pasword string, from string, to string, subject string, msg string) error
}

type RealMailSender struct{}

func (s *RealMailSender) SendMail(host string, port string, username string, password string, from string, to string, subject string, msg string) error {
	addr := host
	if port != "" {
		addr = fmt.Sprintf("%s:%s", host, port)
	}

	body := fmt.Sprintf("subject: %s\n\n%s", subject, msg)

	return smtp.SendMail(
		addr,
		smtp.PlainAuth("", username, password, host),
		from,
		[]string{to},
		[]byte(body))
}
