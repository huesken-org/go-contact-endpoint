package sendmail

import (
	"bytes"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildMessage(t *testing.T) {
	// setup
	from := &mail.Address{Name: "Contact Form", Address: "from@site.example"}
	to := &mail.Address{Address: "to@site.example"}
	date := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	// act
	content, err := buildMessage(from, to, &mail.Address{Address: "jane@visitor.example"}, "Grüße", "name: Jürgen\n", date)

	// test
	require.NoError(t, err)
	parsed, err := mail.ReadMessage(bytes.NewReader(content))
	require.NoError(t, err)

	assert.Equal(t, `"Contact Form" <from@site.example>`, parsed.Header.Get("From"))
	assert.Equal(t, "<to@site.example>", parsed.Header.Get("To"))
	assert.Equal(t, "<jane@visitor.example>", parsed.Header.Get("Reply-To"))
	assert.Regexp(t, `^<\w+@site\.example>$`, parsed.Header.Get("Message-ID"))
	assert.Equal(t, "text/plain; charset=utf-8", parsed.Header.Get("Content-Type"))

	parsedDate, err := parsed.Header.Date()
	require.NoError(t, err)
	assert.True(t, date.Equal(parsedDate))

	subject, err := new(mime.WordDecoder).DecodeHeader(parsed.Header.Get("Subject"))
	require.NoError(t, err)
	assert.Equal(t, "Grüße", subject)

	body, err := io.ReadAll(quotedprintable.NewReader(parsed.Body))
	require.NoError(t, err)
	assert.Equal(t, "name: Jürgen\r\n", string(body))
}

func TestSendMailRejectsInvalidAddresses(t *testing.T) {
	sender := &RealMailSender{}

	err := sender.SendMail("localhost", "0", "", "", "not-an-address", "to@site.example", "", "s", "m")
	assert.ErrorContains(t, err, "invalid from address")

	err = sender.SendMail("localhost", "0", "", "", "from@site.example", "to@site.example\r\nBcc: x@evil.example", "", "s", "m")
	assert.ErrorContains(t, err, "invalid to address")
}

func TestBuildMessageWithoutReplyTo(t *testing.T) {
	addr := &mail.Address{Address: "a@site.example"}
	content, err := buildMessage(addr, addr, nil, "s", "m", time.Now())
	require.NoError(t, err)
	assert.NotContains(t, string(content), "Reply-To")
}
