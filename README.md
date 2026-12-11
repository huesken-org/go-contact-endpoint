# go-contact-endpoint

A lightweight Go service that provides a contact-form backend for static websites. If your site is purely static (hosted on GitHub Pages, Netlify, S3, etc.) but needs a "Contact Us" form, this is the only server-side component you need.

## How it works

The service listens for `POST` requests. When a form is submitted to a configured endpoint, it formats the form fields into an email and sends it via SMTP. On success or failure it redirects the browser to a URL you specify — so your HTML form just needs a plain `action="https://your-contact-endpoint/..."`.

## Configuration

Configuration is loaded from a YAML file (default: `config.yaml`). Any value can be a literal string or an environment variable reference using the `!env` tag.

```yaml
bind: ":8080"

cors_origins:
  - "https://your-static-site.com"

endpoints:
  - host: "your-contact-endpoint.com"
    path: "/contact"
    to_email: !env CONTACT_TO_EMAIL
    from_email: !env CONTACT_FROM_EMAIL
    smpt_host: !env SMTP_HOST
    smpt_port: !env SMTP_PORT
    smpt_user: !env SMTP_USER
    smpt_password: !env SMTP_PASSWORD
    success_redirect: "https://your-static-site.com/thank-you"
    error_redirect: "https://your-static-site.com/error"
```

Multiple endpoints are supported, so one instance can serve several sites or forms. A request is matched by its `Host` header and path; leave out `host` to accept any host.

If the service runs behind a reverse proxy, the proxy must pass on the original `Host` header (for nginx: `proxy_set_header Host $host;`). Otherwise requests will not match and return a 404.

## Usage

```sh
go build -o go-contact-endpoint .
./go-contact-endpoint -config config.yaml
```

The `-config` flag is optional and defaults to `config.yaml` in the current directory.

## HTML form example

```html
<form method="POST" action="https://your-contact-endpoint.com/contact">
  <input name="name" placeholder="Your name" />
  <input name="email" placeholder="Your email" />
  <textarea name="message"></textarea>
  <button type="submit">Send</button>
</form>
```

All submitted form fields are included in the email body. Both `application/x-www-form-urlencoded` (the HTML default) and `multipart/form-data` (e.g. JavaScript's `FormData`) are supported, up to 10 MB per submission. Uploaded files are not forwarded, the email only mentions their names.

## CORS

Configure `cors_origins` with the origin(s) of your static site so browsers allow cross-origin form submissions.
