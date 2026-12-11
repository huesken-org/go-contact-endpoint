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

// StartAndListenForever starts the HTTP server and listens forever (does not return unless a fatal error occurs).
//
// It serves the endpoints defined in `config` and in case of a POST request
// to one of the endpoints, it sends a mail using `mailSender`.
func StartAndListenForever(config *config.Config, mailSender sendmail.MailSender) {
	// enable cors
	corsOrigins := []string{}
	for _, o := range config.CorsOrigins {
		corsOrigins = append(corsOrigins, string(o))
	}
	c := cors.New(cors.Options{
		AllowedOrigins:   corsOrigins,
		AllowedMethods:   []string{"POST"},
		AllowCredentials: false,
	})

	// HTTP server
	addr := string(config.Bind)
	if addr == "" {
		addr = ":8080"
	}
	server := &http.Server{
		Addr:           addr,
		Handler:        c.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { httpHandler(config, mailSender, w, r) })),
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	log.Fatal(server.ListenAndServe())
}

// Handles an HTTP request.
//
// It checks if the request is going to one of the endpoints defined in `config`
// and serves it using `w` and `r`.
//
// If the request results in a contact message, it is send using `mailSender`.
func httpHandler(config *config.Config, mailSender sendmail.MailSender, w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "POST":
		// Is it one of our endpoints?
		for _, endpoint := range config.Endpoints {
			if hostMatches(string(endpoint.Host), r.Host) && r.URL.Path == string(endpoint.Path) {
				r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
				err := sendMail(&endpoint, mailSender, r)
				if err != nil {
					log.Printf("failed to send contact message for host %q, path %q: %v", endpoint.Host, endpoint.Path, err)
					http.Redirect(w, r, string(endpoint.ErrorRedirect), http.StatusSeeOther)
				} else {
					http.Redirect(w, r, string(endpoint.SuccessRedirect), http.StatusSeeOther)
				}
				return
			}
		}
		// no endpoint found
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message": "not found"}`))
	default:
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message": "not found"}`))
	}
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
func sendMail(endpoint *config.EndpointConfig, mailSender sendmail.MailSender, r *http.Request) error {
	err := parseForm(r)
	if err != nil {
		return err
	}

	msg := fmt.Sprintf(`Hi,

	you got a new message! It was send to the host "%s" and path "%s".

	`, endpoint.Host, endpoint.Path)

	for key, value := range r.Form {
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
	err = mailSender.SendMail(
		string(endpoint.SMTPHost),
		string(endpoint.SMTPPort),
		string(endpoint.SMTPUser),
		string(endpoint.SMTPPassword),
		string(endpoint.FromEmail),
		string(endpoint.ToEmail),
		"New Contact Form Message",
		msg)
	if err != nil {
		return err
	}

	return nil
}
