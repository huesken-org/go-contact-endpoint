package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/RudolfVonKrugstein/go-contact-endpoint/config"
	"github.com/RudolfVonKrugstein/go-contact-endpoint/sendmail"
)

// defaultSubject is used for endpoints without a configured subject.
const defaultSubject = "New Contact Form Message"

// message is a submitted contact message. Its JSON form is what scripts and webhooks get.
type message struct {
	Host   string              `json:"host"`
	Path   string              `json:"path"`
	Fields map[string][]string `json:"fields"`
	// Files are the names of uploaded files by field. The content is not forwarded.
	Files map[string][]string `json:"files"`
	Spam  bool                `json:"spam"`
	// SpamReason is empty if the message is not spam.
	SpamReason string `json:"spam_reason"`
}

// newMessage creates the message from the parsed form of `r`. `spam` is nil if it is not spam.
func newMessage(endpoint *config.EndpointConfig, r *http.Request, spam *spamVerdict) *message {
	m := &message{
		Host:   string(endpoint.Host),
		Path:   string(endpoint.Path),
		Fields: contentFields(endpoint.Spam, r.Form),
		Files:  map[string][]string{},
	}
	if r.MultipartForm != nil {
		for key, files := range r.MultipartForm.File {
			for _, file := range files {
				m.Files[key] = append(m.Files[key], file.Filename)
			}
		}
	}
	if spam != nil {
		m.Spam = true
		m.SpamReason = spam.reason
	}
	return m
}

// contentFields returns the fields of the form without the ones that only exist for the spam protection.
// `spam` may be nil.
func contentFields(spam *config.SpamConfig, form url.Values) map[string][]string {
	fields := maps.Clone(map[string][]string(form))
	if spam == nil {
		return fields
	}
	if spam.Altcha != nil {
		delete(fields, altchaField)
	}
	// a filled honeypot field is interesting for the recipient
	if h := spam.Honeypot; h != nil && strings.Join(fields[string(h.Field)], "") == "" {
		delete(fields, string(h.Field))
	}
	return fields
}

// action is what to do with a message.
type action func(m *message) error

// newAction returns the configured action, which is sending a mail by default.
func newAction(cfg *config.ActionConfig, mailSender sendmail.MailSender) action {
	switch {
	case cfg.Script != nil:
		return scriptAction(cfg.Script)
	case cfg.Webhook != nil:
		return webhookAction(cfg.Webhook)
	default:
		return emailAction(cfg, mailSender)
	}
}

func emailAction(cfg *config.ActionConfig, mailSender sendmail.MailSender) action {
	return func(m *message) error {
		subject := string(cfg.Subject)
		if subject == "" {
			subject = defaultSubject
		}
		if m.Spam {
			subject = "[SPAM] " + subject
		}
		return mailSender.SendMail(
			string(cfg.SMTPHost),
			string(cfg.SMTPPort),
			string(cfg.SMTPUser),
			string(cfg.SMTPPassword),
			string(cfg.FromEmail),
			string(cfg.ToEmail),
			replyTo(m, string(cfg.ReplyToField)),
			subject,
			mailBody(m))
	}
}

// replyTo returns the mail address in the form field, or an empty string if it is not usable.
//
// The address is entered by the visitor. A typo in it must not prevent the mail from being sent.
func replyTo(m *message, field string) string {
	values := m.Fields[field]
	if len(values) == 0 {
		return ""
	}
	addr, err := mail.ParseAddress(values[0])
	if err != nil {
		return ""
	}
	// not all mail servers accept headers with non-ASCII characters
	for _, c := range addr.Address {
		if c > unicode.MaxASCII {
			return ""
		}
	}
	// drops the display name, String does the necessary quoting
	return (&mail.Address{Address: addr.Address}).String()
}

func mailBody(m *message) string {
	var body strings.Builder
	fmt.Fprintf(&body, "Hi,\n\nyou got a new message! It was sent to the host %q and path %q.\n", m.Host, m.Path)

	// Maps have a random order, sort the fields so that all mails look the same.
	for _, key := range slices.Sorted(maps.Keys(m.Fields)) {
		fmt.Fprintf(&body, "\n%s: %s\n", key, strings.Join(m.Fields[key], ", "))
	}

	// Files are not forwarded, but the recipient should know that there were some.
	for _, key := range slices.Sorted(maps.Keys(m.Files)) {
		for _, name := range m.Files[key] {
			fmt.Fprintf(&body, "\n%s: (file %q was uploaded, but is not included)\n", key, name)
		}
	}
	return body.String()
}

// scriptAction runs the script with the message on stdin. It fails if the exit code is not 0.
//
// The message comes from an untrusted source, so it is never made part of the command.
func scriptAction(cfg *config.ScriptConfig) action {
	command := []string{}
	for _, c := range cfg.Command {
		command = append(command, string(c))
	}
	return func(m *message) error {
		input, err := json.Marshal(m)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Timeout))
		defer cancel()

		cmd := exec.CommandContext(ctx, command[0], command[1:]...)
		cmd.Stdin = bytes.NewReader(input)
		// output becomes part of the log of the service
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		// do not wait forever for children of a killed script
		cmd.WaitDelay = time.Second

		if err := cmd.Run(); err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("script timed out after %s", time.Duration(cfg.Timeout))
			}
			return fmt.Errorf("script failed: %w", err)
		}
		return nil
	}
}

// webhookAction posts the message to the URL. It fails if the response status is not 2xx.
func webhookAction(cfg *config.WebhookConfig) action {
	client := &http.Client{
		Timeout: time.Duration(cfg.Timeout),
		// Following a redirect may turn the POST into a GET and lose the message, so treat it as failure.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(m *message) error {
		body, err := json.Marshal(m)
		if err != nil {
			return err
		}
		req, err := http.NewRequest(http.MethodPost, string(cfg.URL), bytes.NewReader(body))
		if err != nil {
			return errors.New("webhook failed: invalid url")
		}
		req.Header.Set("Content-Type", "application/json")
		for name, value := range cfg.Headers {
			req.Header.Set(name, string(value))
		}

		resp, err := client.Do(req)
		if err != nil {
			// url.Error contains the URL, which may contain secrets that do not belong into the log
			var urlErr *url.Error
			if errors.As(err, &urlErr) {
				err = urlErr.Err
			}
			return fmt.Errorf("webhook failed: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return fmt.Errorf("webhook failed: status %s", resp.Status)
		}
		return nil
	}
}
