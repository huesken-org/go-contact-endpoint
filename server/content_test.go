package server

import (
	"net/url"
	"testing"

	"github.com/RudolfVonKrugstein/go-contact-endpoint/config"
	"github.com/stretchr/testify/assert"
)

func TestContentCheck(t *testing.T) {
	maxLinks := config.Int(1)
	cfg := &config.SpamConfig{
		Honeypot: &config.HoneypotConfig{Field: "website"},
		Altcha:   &config.AltchaConfig{},
		Content: &config.ContentConfig{
			MaxLinks:       &maxLinks,
			BlockedWords:   []config.EnvVar{"cialis", "SEO-Services", "glücksspiel"},
			RequiredFields: []config.EnvVar{"message"},
		},
	}
	tests := []struct {
		name   string
		form   url.Values
		reason string
	}{
		{"fine", url.Values{"message": {"see https://www.a.example"}}, ""},
		{"links in several fields", url.Values{"message": {"HTTP://a.example"}, "name": {"www.b.example"}}, "too many links (2)"},
		{"links without spaces", url.Values{"message": {"https://a.examplehttps://b.example"}}, "too many links (2)"},
		{"blocked word", url.Values{"message": {"Buy CIALIS!"}}, `blocked word "cialis"`},
		{"blocked phrase", url.Values{"message": {"best seo\nservices"}}, `blocked word "SEO-Services"`},
		{"blocked non-ascii word", url.Values{"message": {"(GLÜCKSSPIEL)"}}, `blocked word "glücksspiel"`},
		{"part of another word", url.Values{"message": {"I am a specialist"}}, ""},
		{"required field missing", url.Values{"name": {"Jane"}}, `required field "message" is empty`},
		{"required field blank", url.Values{"message": {" \n"}}, `required field "message" is empty`},
		{"altcha solution is no content", url.Values{"message": {"hi"}, "altcha": {"cialis"}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := submission{Request: newFormRequest(tt.form)}
			assert.Equal(t, tt.reason, contentCheck(cfg)(s))
		})
	}
}
