// Package server implements the http server for the endpoints.
package server

import (
	"context"
	"encoding/json"
	"errors"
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

const writeTimeout = 10 * time.Second

// Run starts the HTTP server and serves requests until `ctx` is done. It then stops accepting
// new requests, and returns nil when all running ones are finished.
//
// It serves the endpoints defined in `config` and in case of a POST request
// to one of the endpoints, it runs its action (by default sending a mail using `mailSender`).
func Run(ctx context.Context, config *config.Config, mailSender sendmail.MailSender) error {
	// HTTP server
	addr := string(config.Bind)
	if addr == "" {
		addr = ":8080"
	}
	server := &http.Server{
		Addr:           addr,
		Handler:        newHandler(config, mailSender),
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   writeTimeout,
		MaxHeaderBytes: 1 << 20,
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return serve(ctx, server, listener)
}

func serve(ctx context.Context, server *http.Server, listener net.Listener) error {
	failed := make(chan error, 1)
	go func() { failed <- server.Serve(listener) }()

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	log.Print("shutting down, waiting for running submissions")
	// This does not need a timeout, because all actions and checks have one.
	return server.Shutdown(context.Background())
}

// handler serves the endpoints defined in the config.
type handler struct {
	endpoints      []*endpoint
	trustedProxies []config.IPRange
}

// endpoint is a configured endpoint together with the state of its spam protection.
type endpoint struct {
	config config.EndpointConfig
	spam   *spamFilter
	action action
}

// newHandler creates the HTTP handler for all endpoints, including CORS.
//
// Endpoints without another action send their messages using `mailSender`.
func newHandler(config *config.Config, mailSender sendmail.MailSender) http.Handler {
	corsOrigins := []string{}
	for _, o := range config.CorsOrigins {
		corsOrigins = append(corsOrigins, string(o))
	}
	c := cors.New(cors.Options{
		AllowedOrigins:   corsOrigins,
		AllowedMethods:   []string{"GET", "POST"}, // GET is for ALTCHA challenges
		AllowCredentials: false,
	})

	h := &handler{trustedProxies: config.TrustedProxies}
	for _, e := range config.Endpoints {
		h.endpoints = append(h.endpoints, &endpoint{config: e, spam: newSpamFilter(&e, c, mailSender), action: newAction(&e.ActionConfig, mailSender)})
	}
	return c.Handler(h)
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e := h.findEndpoint(r)
	switch {
	case e != nil && r.Method == http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)

		// The action may take longer than the write timeout, so let that only start with the response.
		// Errors are ignored, not every ResponseWriter (in tests) has deadlines.
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Time{})
		location := h.submit(e, r)
		_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))

		http.Redirect(w, r, location, http.StatusSeeOther)
	case e != nil && r.Method == http.MethodGet && e.spam.altcha != nil:
		serveChallenge(e, w)
	default:
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message": "not found"}`))
	}
}

// findEndpoint returns the endpoint the request is for, or nil if there is none.
func (h *handler) findEndpoint(r *http.Request) *endpoint {
	for _, e := range h.endpoints {
		if hostMatches(string(e.config.Host), r.Host) && r.URL.Path == string(e.config.Path) {
			return e
		}
	}
	return nil
}

// serveChallenge responds with a new challenge for the ALTCHA widget.
func serveChallenge(e *endpoint, w http.ResponseWriter) {
	challenge, err := e.spam.altcha.challenge()
	if err != nil {
		log.Printf("failed to create altcha challenge for host %q, path %q: %v", e.config.Host, e.config.Path, err)
		http.Error(w, `{"message": "internal error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store") // every challenge can only be used once
	_ = json.NewEncoder(w).Encode(challenge)
}

// submit handles a form submission to `e` and returns the URL to redirect to.
func (h *handler) submit(e *endpoint, r *http.Request) string {
	if err := parseForm(r); err != nil {
		log.Printf("failed to read contact message for host %q, path %q: %v", e.config.Host, e.config.Path, err)
		return string(e.config.ErrorRedirect)
	}

	ip := clientIP(r, h.trustedProxies)
	action, redirect := e.action, e.config.SuccessRedirect
	spam := e.spam.check(submission{r, ip})
	if spam != nil {
		log.Printf("spam for host %q, path %q from %s: %s, action: %s", e.config.Host, e.config.Path, ip, spam.reason, spam.reaction.Action)
		if spam.reaction.Redirect != "" {
			redirect = spam.reaction.Redirect
		}
		if spam.reaction.Action != config.SpamActionSend {
			return string(redirect)
		}
		if spam.action != nil {
			action = spam.action
		}
	}

	if err := action(newMessage(&e.config, r, spam)); err != nil {
		log.Printf("failed to process contact message for host %q, path %q: %v", e.config.Host, e.config.Path, err)
		return string(e.config.ErrorRedirect)
	}
	return string(redirect)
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
