// Package server implements the http server for the endpoints.
package server

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/RudolfVonKrugstein/go-contact-endpoint/config"
	"github.com/RudolfVonKrugstein/go-contact-endpoint/sendmail"
	"github.com/rs/cors"
)

// maxBodyBytes limits the size of a submitted form, including uploaded files.
const maxBodyBytes = 10 << 20

const mailSubject = "New Contact Form Message"

// StartAndListenForever starts the HTTP server and listens forever (does not return unless a fatal error occurs).
//
// It serves the endpoints defined in `config` and in case of a POST request
// to one of the endpoints, it sends a mail using `mailSender`.
func StartAndListenForever(config *config.Config, mailSender sendmail.MailSender) {
	// HTTP server
	addr := string(config.Bind)
	if addr == "" {
		addr = ":8080"
	}
	server := &http.Server{
		Addr:           addr,
		Handler:        newHandler(config, mailSender),
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	log.Fatal(server.ListenAndServe())
}

// handler serves the endpoints defined in the config.
type handler struct {
	endpoints      []*endpoint
	trustedProxies []config.IPRange
	mailSender     sendmail.MailSender
}

// endpoint is a configured endpoint together with the state of its spam protection.
type endpoint struct {
	config config.EndpointConfig
	spam   *spamFilter
}

// newHandler creates the HTTP handler for all endpoints, including CORS.
//
// If a request results in a contact message, it is send using `mailSender`.
func newHandler(config *config.Config, mailSender sendmail.MailSender) http.Handler {
	corsOrigins := []string{}
	for _, o := range config.CorsOrigins {
		corsOrigins = append(corsOrigins, string(o))
	}
	c := cors.New(cors.Options{
		AllowedOrigins:   corsOrigins,
		AllowedMethods:   []string{"POST"},
		AllowCredentials: false,
	})

	h := &handler{trustedProxies: config.TrustedProxies, mailSender: mailSender}
	for _, e := range config.Endpoints {
		h.endpoints = append(h.endpoints, &endpoint{config: e, spam: newSpamFilter(e.Spam, c)})
	}
	return c.Handler(h)
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		for _, e := range h.endpoints {
			if hostMatches(string(e.config.Host), r.Host) && r.URL.Path == string(e.config.Path) {
				r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
				http.Redirect(w, r, h.submit(e, r), http.StatusSeeOther)
				return
			}
		}
	}
	w.WriteHeader(http.StatusNotFound)
	w.Write([]byte(`{"message": "not found"}`))
}

// submit handles a form submission to `e` and returns the URL to redirect to.
func (h *handler) submit(e *endpoint, r *http.Request) string {
	if err := parseForm(r); err != nil {
		log.Printf("failed to read contact message for host %q, path %q: %v", e.config.Host, e.config.Path, err)
		return string(e.config.ErrorRedirect)
	}

	to, subject := string(e.config.ToEmail), mailSubject

	ip := clientIP(r, h.trustedProxies)
	if spam := e.spam.check(submission{r, ip}); spam != nil {
		log.Printf("spam for host %q, path %q from %s: %s, action: %s", e.config.Host, e.config.Path, ip, spam.reason, spam.reaction.Action)
		switch spam.reaction.Action {
		case config.SpamActionSend:
			subject = "[SPAM] " + subject
			if spam.reaction.ToEmail != "" {
				to = string(spam.reaction.ToEmail)
			}
		case config.SpamActionRedirect:
			return string(spam.reaction.Redirect)
		default:
			return string(e.config.SuccessRedirect)
		}
	}

	if err := sendMail(&e.config, h.mailSender, r, to, subject); err != nil {
		log.Printf("failed to send contact message for host %q, path %q: %v", e.config.Host, e.config.Path, err)
		return string(e.config.ErrorRedirect)
	}
	return string(e.config.SuccessRedirect)
}

// hostMatches reports whether the Host header `requestHost` belongs to the configured host.
//
// The comparison ignores case, and the port of `requestHost` unless `configured` has one too.
// An empty `configured` host matches every request.
func hostMatches(configured string, requestHost string) bool {
	if configured == "" || strings.EqualFold(configured, requestHost) {
		return true
	}
	host, _, err := net.SplitHostPort(requestHost)
	return err == nil && strings.EqualFold(configured, host)
}

// parseForm parses url-encoded as well as multipart forms into `r.Form`.
func parseForm(r *http.Request) error {
	// Needs its own call, ParseMultipartForm hides errors of url-encoded forms behind ErrNotMultipart.
	if err := r.ParseForm(); err != nil {
		return err
	}
	if err := r.ParseMultipartForm(maxBodyBytes); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		return err
	}
	return nil
}

// Does the actual formatting and sending of the mail.
//
// It uses the information from the `endpoint` config and sends the mail using `mailSender`.
// The form of `r` must be parsed.
func sendMail(endpoint *config.EndpointConfig, mailSender sendmail.MailSender, r *http.Request, to string, subject string) error {
	msg := fmt.Sprintf(`Hi,

	you got a new message! It was send to the host "%s" and path "%s".

	`, endpoint.Host, endpoint.Path)

	for key, value := range r.Form {
		// the empty honeypot field is of no interest to the recipient
		if spam := endpoint.Spam; spam != nil && spam.Honeypot != nil && key == string(spam.Honeypot.Field) && strings.Join(value, "") == "" {
			continue
		}
		msg = fmt.Sprintf("%s\n%s: %s\n", msg, key, value)
	}

	// Files are not forwarded, but the recipient should know that there were some.
	if r.MultipartForm != nil {
		for key, files := range r.MultipartForm.File {
			for _, file := range files {
				msg = fmt.Sprintf("%s\n%s: (file %q was uploaded, but is not included)\n", msg, key, file.Filename)
			}
		}
	}

	// send the mail
	return mailSender.SendMail(
		string(endpoint.SMTPHost),
		string(endpoint.SMTPPort),
		string(endpoint.SMTPUser),
		string(endpoint.SMTPPassword),
		string(endpoint.FromEmail),
		to,
		subject,
		msg)
}
