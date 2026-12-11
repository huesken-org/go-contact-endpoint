package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/RudolfVonKrugstein/go-contact-endpoint/config"
	"github.com/mattn/go-jev"
)

// maxJevFieldLength limits the characters sent per field. Without it, spam could
// avoid the check by being too long for the model.
const maxJevFieldLength = 10000

// jevCheck asks the AI model Jev if the message is spam. `endpoint.Spam.Jev` must be set.
//
// If there is no usable answer, the message is not considered spam: losing a real message is worse.
func jevCheck(endpoint *config.EndpointConfig) spamCheck {
	cfg := endpoint.Spam.Jev
	options := []jev.ClientOption{
		jev.WithAPIKey(string(cfg.APIKey)),
		jev.WithModel(string(cfg.Model)),
		jev.WithTimeout(time.Duration(cfg.Timeout)),
	}
	if cfg.URL != "" {
		options = append(options, jev.WithURL(jev.Endpoint(string(cfg.URL))))
	}
	client := jev.NewClient(options...)

	return func(s submission) string {
		fields := jevFields(cfg, contentFields(endpoint.Spam, s.Form))
		if len(fields) == 0 {
			return ""
		}

		probability, err := askJev(client, string(cfg.Instructions), fields)
		if err != nil {
			log.Printf("jev check skipped for host %q, path %q: %v", endpoint.Host, endpoint.Path, err)
			return ""
		}
		if probability < float64(cfg.Threshold) {
			// helps to find the right threshold
			log.Printf("jev spam probability for host %q, path %q: %.2f, not spam", endpoint.Host, endpoint.Path, probability)
			return ""
		}
		return fmt.Sprintf("jev spam probability %.2f", probability)
	}
}

// jevFields returns the non-empty fields that are configured to be sent.
func jevFields(cfg *config.JevConfig, form map[string][]string) map[string]string {
	fields := map[string]string{}
	for _, name := range cfg.Fields {
		value := strings.TrimSpace(strings.Join(form[string(name)], ", "))
		if runes := []rune(value); len(runes) > maxJevFieldLength {
			value = string(runes[:maxJevFieldLength])
		}
		if value != "" {
			fields[string(name)] = value
		}
	}
	return fields
}

// askJev returns the probability that the answer to the question is yes.
func askJev(client *jev.Client, question string, fields map[string]string) (float64, error) {
	answer, err := client.Ask(context.Background(), fields, jev.Question{Type: "noul", Instructions: question})
	if err != nil {
		// the body of the response may repeat the message, which does not belong into the log
		var apiErr *jev.APIError
		if errors.As(err, &apiErr) {
			return 0, fmt.Errorf("status %d", apiErr.Status)
		}
		return 0, err
	}

	// answer.Noul is also 0 if the probability is missing
	var raw struct {
		Noul *float64 `json:"noul"`
	}
	if err := json.Unmarshal(answer.Raw, &raw); err != nil || raw.Noul == nil || *raw.Noul < 0 || *raw.Noul > 1 {
		return 0, errors.New("unexpected response: no valid probability")
	}
	return *raw.Noul, nil
}
