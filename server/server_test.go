package server

import (
	"bytes"
	"errors"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/RudolfVonKrugstein/go-contact-endpoint/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// MockMailSender is a mock implementation of sendmail.MailSender
type MockMailSender struct {
	mock.Mock
}

func (m *MockMailSender) SendMail(host string, port string, username string, password string, from string, to string, replyTo string, subject string, msg string) error {
	args := m.Called(host, port, username, password, from, to, replyTo, subject, msg)
	return args.Error(0)
}

func createTestConfig() *config.Config {
	return &config.Config{
		Bind:        ":8080",
		CorsOrigins: []config.EnvVar{"http://example.com"},
		Endpoints: []config.EndpointConfig{
			{
				Host: "example.com",
				Path: "/contact",
				ActionConfig: config.ActionConfig{
					ToEmail:      "admin@example.com",
					Subject:      "Contact Form",
					FromEmail:    "noreply@example.com",
					SMTPHost:     "smtp.example.com",
					SMTPPort:     "587",
					SMTPUser:     "user",
					SMTPPassword: "password",
				},
				SuccessRedirect: "http://example.com/success",
				ErrorRedirect:   "http://example.com/error",
			},
		},
	}
}

func TestPostToValidEndpointSuccess(t *testing.T) {
	// setup
	cfg := createTestConfig()
	mockSender := new(MockMailSender)
	mockSender.On("SendMail",
		"smtp.example.com",
		"587",
		"user",
		"password",
		"noreply@example.com",
		"admin@example.com",
		"",
		"Contact Form",
		mock.AnythingOfType("string"),
	).Return(nil)

	form := url.Values{}
	form.Add("name", "John Doe")
	form.Add("message", "Hello World")

	req := httptest.NewRequest("POST", "/contact", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	// act
	newHandler(cfg, mockSender).ServeHTTP(w, req)

	// test
	assert.Equal(t, http.StatusSeeOther, w.Code)
	assert.Equal(t, "http://example.com/success", w.Header().Get("Location"))
	mockSender.AssertExpectations(t)
}

func TestPostToValidEndpointMailError(t *testing.T) {
	// setup
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })

	cfg := createTestConfig()
	mockSender := new(MockMailSender)
	mockSender.On("SendMail",
		mock.Anything,
		mock.Anything,
		mock.Anything,
		mock.Anything,
		mock.Anything,
		mock.Anything,
		mock.Anything,
		mock.Anything,
		mock.Anything,
	).Return(errors.New("smtp error"))

	form := url.Values{}
	form.Add("name", "John Doe")

	req := httptest.NewRequest("POST", "/contact", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	// act
	newHandler(cfg, mockSender).ServeHTTP(w, req)

	// test
	assert.Equal(t, http.StatusSeeOther, w.Code)
	assert.Equal(t, "http://example.com/error", w.Header().Get("Location"))
	assert.Contains(t, logs.String(), "smtp error")
	assert.NotContains(t, logs.String(), "John Doe")
	mockSender.AssertExpectations(t)
}

func TestPostToInvalidEndpointNotFound(t *testing.T) {
	// setup
	cfg := createTestConfig()
	mockSender := new(MockMailSender)

	req := httptest.NewRequest("POST", "/nonexistent", nil)
	w := httptest.NewRecorder()

	// act
	newHandler(cfg, mockSender).ServeHTTP(w, req)

	// test
	assert.Equal(t, http.StatusNotFound, w.Code)
	assert.Contains(t, w.Body.String(), "not found")
	mockSender.AssertNotCalled(t, "SendMail")
}

func TestGetRequestNotFound(t *testing.T) {
	// setup
	cfg := createTestConfig()
	mockSender := new(MockMailSender)

	req := httptest.NewRequest("GET", "/contact", nil)
	w := httptest.NewRecorder()

	// act
	newHandler(cfg, mockSender).ServeHTTP(w, req)

	// test
	assert.Equal(t, http.StatusNotFound, w.Code)
	assert.Contains(t, w.Body.String(), "not found")
	mockSender.AssertNotCalled(t, "SendMail")
}

func TestMultipleEndpoints(t *testing.T) {
	// setup
	cfg := &config.Config{
		Endpoints: []config.EndpointConfig{
			{
				Path: "/contact1",
				ActionConfig: config.ActionConfig{
					ToEmail:      "admin1@example.com",
					FromEmail:    "noreply@example.com",
					SMTPHost:     "smtp.example.com",
					SMTPPort:     "587",
					SMTPUser:     "user",
					SMTPPassword: "password",
				},
				SuccessRedirect: "http://example.com/success1",
				ErrorRedirect:   "http://example.com/error1",
			},
			{
				Path: "/contact2",
				ActionConfig: config.ActionConfig{
					ToEmail:      "admin2@example.com",
					FromEmail:    "noreply@example.com",
					SMTPHost:     "smtp.example.com",
					SMTPPort:     "587",
					SMTPUser:     "user",
					SMTPPassword: "password",
				},
				SuccessRedirect: "http://example.com/success2",
				ErrorRedirect:   "http://example.com/error2",
			},
		},
	}

	mockSender := new(MockMailSender)
	mockSender.On("SendMail",
		mock.Anything, mock.Anything, mock.Anything, mock.Anything,
		mock.Anything, "admin2@example.com", mock.Anything, mock.Anything, mock.Anything,
	).Return(nil)

	form := url.Values{}
	form.Add("name", "Jane Doe")

	req := httptest.NewRequest("POST", "/contact2", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	// act
	newHandler(cfg, mockSender).ServeHTTP(w, req)

	// test
	assert.Equal(t, http.StatusSeeOther, w.Code)
	assert.Equal(t, "http://example.com/success2", w.Header().Get("Location"))
	mockSender.AssertExpectations(t)
}

func TestFormatsMessageCorrectly(t *testing.T) {
	// setup
	endpoint := &config.EndpointConfig{
		Host: "example.com",
		Path: "/contact",
		ActionConfig: config.ActionConfig{
			ToEmail:      "admin@example.com",
			FromEmail:    "noreply@example.com",
			SMTPHost:     "smtp.example.com",
			SMTPPort:     "587",
			SMTPUser:     "user",
			SMTPPassword: "password",
		},
	}

	mockSender := new(MockMailSender)
	var capturedMsg string
	mockSender.On("SendMail",
		"smtp.example.com",
		"587",
		"user",
		"password",
		"noreply@example.com",
		"admin@example.com",
		"",
		"New Contact Form Message",
		mock.AnythingOfType("string"),
	).Run(func(args mock.Arguments) {
		capturedMsg = args.Get(8).(string)
	}).Return(nil)

	form := url.Values{}
	form.Add("name", "John Doe")
	form.Add("email", "john@example.com")

	req := httptest.NewRequest("POST", "/contact", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	// act
	cfg := &config.Config{Endpoints: []config.EndpointConfig{*endpoint}}
	newHandler(cfg, mockSender).ServeHTTP(httptest.NewRecorder(), req)

	// test
	assert.Contains(t, capturedMsg, "example.com")
	assert.Contains(t, capturedMsg, "/contact")
	assert.Contains(t, capturedMsg, "name:")
	assert.Contains(t, capturedMsg, "John Doe")
	assert.Contains(t, capturedMsg, "email:")
	assert.Contains(t, capturedMsg, "john@example.com")
	mockSender.AssertExpectations(t)
}

func TestInvalidFormData(t *testing.T) {
	// setup
	mockSender := new(MockMailSender)

	// Create a request with invalid form data (wrong content-type for the body)
	req := httptest.NewRequest("POST", "/contact", strings.NewReader("%invalid"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	// act
	w := httptest.NewRecorder()
	newHandler(createTestConfig(), mockSender).ServeHTTP(w, req)

	// test
	// Form parsing should fail with invalid percent-encoded data
	assert.Equal(t, "http://example.com/error", w.Header().Get("Location"))
	mockSender.AssertNotCalled(t, "SendMail")
}

func TestEndpointsWithSamePathAreSelectedByHost(t *testing.T) {
	cfg := &config.Config{
		Endpoints: []config.EndpointConfig{
			{Host: "a.example", Path: "/contact", ActionConfig: config.ActionConfig{ToEmail: "owner@a.example"}, SuccessRedirect: "https://a.example/ok"},
			{Host: "b.example", Path: "/contact", ActionConfig: config.ActionConfig{ToEmail: "owner@b.example"}, SuccessRedirect: "https://b.example/ok"},
		},
	}

	tests := []struct {
		host     string
		to       string // empty if no mail should be sent
		location string
	}{
		{"a.example", "owner@a.example", "https://a.example/ok"},
		{"b.example", "owner@b.example", "https://b.example/ok"},
		{"B.example:8080", "owner@b.example", "https://b.example/ok"},
		{"unknown.example", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			// setup
			mockSender := new(MockMailSender)
			if tt.to != "" {
				mockSender.On("SendMail",
					mock.Anything, mock.Anything, mock.Anything, mock.Anything,
					mock.Anything, tt.to, mock.Anything, mock.Anything, mock.Anything,
				).Return(nil)
			}
			req := httptest.NewRequest("POST", "/contact", strings.NewReader("name=Jane"))
			req.Host = tt.host
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()

			// act
			newHandler(cfg, mockSender).ServeHTTP(w, req)

			// test
			if tt.to == "" {
				assert.Equal(t, http.StatusNotFound, w.Code)
			} else {
				assert.Equal(t, http.StatusSeeOther, w.Code)
			}
			assert.Equal(t, tt.location, w.Header().Get("Location"))
			mockSender.AssertExpectations(t)
		})
	}
}

func TestPostMultipartForm(t *testing.T) {
	tests := []struct {
		name     string
		fileSize int
		truncate bool
		location string
	}{
		{"complete", 10, false, "http://example.com/success"},
		{"too large", maxBodyBytes, false, "http://example.com/error"},
		{"truncated", 10, true, "http://example.com/error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			var body bytes.Buffer
			form := multipart.NewWriter(&body)
			assert.NoError(t, form.WriteField("name", "John Doe"))
			file, err := form.CreateFormFile("attachment", "cv.pdf")
			assert.NoError(t, err)
			_, err = file.Write(bytes.Repeat([]byte("x"), tt.fileSize))
			assert.NoError(t, err)
			assert.NoError(t, form.Close())
			if tt.truncate {
				body.Truncate(body.Len() - 20)
			}

			success := tt.location == "http://example.com/success"
			mockSender := new(MockMailSender)
			var capturedMsg string
			if success {
				mockSender.On("SendMail",
					mock.Anything, mock.Anything, mock.Anything, mock.Anything,
					mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything,
				).Run(func(args mock.Arguments) {
					capturedMsg = args.String(8)
				}).Return(nil)
			}

			req := httptest.NewRequest("POST", "/contact", &body)
			req.Header.Set("Content-Type", form.FormDataContentType())
			w := httptest.NewRecorder()

			// act
			newHandler(createTestConfig(), mockSender).ServeHTTP(w, req)

			// test
			assert.Equal(t, http.StatusSeeOther, w.Code)
			assert.Equal(t, tt.location, w.Header().Get("Location"))
			if success {
				assert.Contains(t, capturedMsg, "John Doe")
				assert.Contains(t, capturedMsg, "cv.pdf")
			}
			mockSender.AssertExpectations(t)
		})
	}
}

func TestMailSubject(t *testing.T) {
	for configured, expected := range map[config.EnvVar]string{"Hello": "Hello", "": "New Contact Form Message"} {
		cfg := createTestConfig()
		cfg.Endpoints[0].Subject = configured
		sender := &recordingSender{}

		post(newHandler(cfg, sender), "name=Jane", "", "192.0.2.1:1")

		if assert.Len(t, sender.mails, 1) {
			assert.Equal(t, expected, sender.mails[0].subject)
		}
	}
}

func TestMailBody(t *testing.T) {
	sender := &recordingSender{}

	post(newHandler(createTestConfig(), sender), "topic=a&name=John+Doe&topic=b&message=line1%0Aline2", "", "192.0.2.1:1")

	if assert.Len(t, sender.mails, 1) {
		assert.Equal(t, `Hi,

you got a new message! It was sent to the host "example.com" and path "/contact".

message: line1
line2

name: John Doe

topic: a, b
`, sender.mails[0].msg)
	}
}

func TestReplyTo(t *testing.T) {
	tests := []struct{ name, field, value, want string }{
		{"valid", "email", "jane@visitor.example", "<jane@visitor.example>"},
		{"display name is dropped", "email", "Boss <jane@visitor.example>", "<jane@visitor.example>"},
		{"not configured", "", "jane@visitor.example", ""},
		{"field not submitted", "mail", "jane@visitor.example", ""},
		{"empty", "email", "", ""},
		{"typo", "email", "jane@", ""},
		{"several addresses", "email", "a@visitor.example, b@visitor.example", ""},
		{"header injection", "email", "jane@visitor.example\r\nBcc: x@evil.example", ""},
		{"non-ascii", "email", "jürgen@visitor.example", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := createTestConfig()
			cfg.Endpoints[0].ReplyToField = config.EnvVar(tt.field)
			sender := &recordingSender{}

			location := post(newHandler(cfg, sender), url.Values{"email": {tt.value}}.Encode(), "", "192.0.2.1:1")

			// the mail is always sent, even without a usable address
			assert.Equal(t, success, location)
			if assert.Len(t, sender.mails, 1) {
				assert.Equal(t, tt.want, sender.mails[0].replyTo)
			}
		})
	}
}
