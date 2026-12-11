package server

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/RudolfVonKrugstein/go-contact-endpoint/config"
)

// linkPattern matches the beginning of links, so that every link is counted once.
var linkPattern = regexp.MustCompile(`(?i)https?://|\bwww\.`)

// contentCheck checks the fields of the message itself. `spam.Content` must be set.
func contentCheck(spam *config.SpamConfig) spamCheck {
	cfg := spam.Content
	return func(s submission) string {
		fields := contentFields(spam, s.Form)

		for _, field := range cfg.RequiredFields {
			if strings.TrimSpace(strings.Join(fields[string(field)], "")) == "" {
				return fmt.Sprintf("required field %q is empty", field)
			}
		}

		links := 0
		for _, name := range slices.Sorted(maps.Keys(fields)) {
			for _, value := range fields[name] {
				links += countLinks(value)
				words := normalizeWords(value)
				for _, blocked := range cfg.BlockedWords {
					if strings.Contains(words, normalizeWords(string(blocked))) {
						return fmt.Sprintf("blocked word %q", blocked)
					}
				}
			}
		}
		if cfg.MaxLinks != nil && links > int(*cfg.MaxLinks) {
			return fmt.Sprintf("too many links (%d)", links)
		}
		return ""
	}
}

func countLinks(s string) int {
	// "https://www." is the beginning of a single link
	return len(linkPattern.FindAllString(strings.ReplaceAll(strings.ToLower(s), "://www.", "://"), -1))
}

// normalizeWords returns the lower case words of `s`, each surrounded by single spaces.
// This way only whole words are found in it, "cialis" is not part of "specialist".
func normalizeWords(s string) string {
	words := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r)
	})
	return " " + strings.Join(words, " ") + " "
}
