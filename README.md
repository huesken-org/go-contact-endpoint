# go-contact-endpoint

A lightweight Go service that provides a contact-form backend for static websites. If your site is purely static (hosted on GitHub Pages, Netlify, S3, etc.) but needs a "Contact Us" form, this is the only server-side component you need.

## How it works

The service listens for `POST` requests. When a form is submitted to a configured endpoint, it formats the form fields into an email and sends it via SMTP. Alternatively, it can run a script or call another HTTP endpoint. On success or failure it redirects the browser to a URL you specify — so your HTML form just needs a plain `action="https://your-contact-endpoint/..."`.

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
    subject: "New message from my site" # optional
    reply_to_field: "email" # optional, see below
    smtp_host: !env SMTP_HOST
    smtp_port: !env SMTP_PORT
    smtp_user: !env SMTP_USER
    smtp_password: !env SMTP_PASSWORD
    success_redirect: "https://your-static-site.com/thank-you"
    error_redirect: "https://your-static-site.com/error"
```

Set `reply_to_field` to the name of the form field in which visitors enter their email address. Replying to the email then goes to the visitor instead of `from_email`. If the field does not contain a valid address, the email is sent without `Reply-To`.

The connection to the mail server is encrypted from the start on port 465, and with STARTTLS on all other ports if the server supports it. Leave out `smtp_user` and `smtp_password` for a server without a login. Sending a mail fails if it takes longer than 30 seconds.

Multiple endpoints are supported, so one instance can serve several sites or forms. A request is matched by its `Host` header and path; leave out `host` to accept any host.

If the service runs behind a reverse proxy, the proxy must pass on the original `Host` header (for nginx: `proxy_set_header Host $host;`). Otherwise requests will not match and return a 404.

## Actions

By default, an endpoint sends an email. To do something else, replace the email settings (`to_email`, `from_email`, `subject`, `reply_to_field` and `smtp_*`) of the endpoint with one of the following. The same actions can be used [for spam](#reactions).

### Run a script

```yaml
endpoints:
  - host: "your-contact-endpoint.com"
    path: "/contact"
    script:
      command: ["/usr/local/bin/handle-message", "--verbose"]
      timeout: 10s # optional, this is the default
    success_redirect: "https://your-static-site.com/thank-you"
    error_redirect: "https://your-static-site.com/error"
```

The script gets the message as JSON on stdin. It has failed if its exit code is not 0 or if it exceeds the timeout, in which case it is killed. Its output becomes part of the output of the service, and it inherits the environment variables of the service.

The command is not run by a shell. The message is untrusted input, so be careful not to let a shell interpret it in your script either.

### Call another endpoint

```yaml
endpoints:
  - host: "your-contact-endpoint.com"
    path: "/contact"
    webhook:
      url: !env WEBHOOK_URL
      headers: # optional
        Authorization: !env WEBHOOK_AUTHORIZATION
      timeout: 10s # optional, this is the default
    success_redirect: "https://your-static-site.com/thank-you"
    error_redirect: "https://your-static-site.com/error"
```

The message is sent as JSON in a `POST` request. Every response status other than 2xx is a failure, including redirects.

### JSON format

```json
{
  "host": "your-contact-endpoint.com",
  "path": "/contact",
  "fields": {"name": ["John Doe"], "topic": ["sales", "support"]},
  "files": {"attachment": ["cv.pdf"]},
  "spam": false,
  "spam_reason": ""
}
```

Fields are always lists, because a form can contain the same field several times. `files` only contains the names of uploaded files. `spam` can only be `true` if you use the `send` reaction of the [spam protection](#spam-protection).

## Usage

```sh
go build -o go-contact-endpoint .
./go-contact-endpoint -config config.yaml
```

The `-config` flag is optional and defaults to `config.yaml` in the current directory.

Or with Docker, adding an `-e` option for every variable you use with `!env`:

```sh
docker run -d --name go-contact-endpoint --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v ./config.yaml:/etc/go-contact-endpoint/config.yaml:ro \
  ghcr.io/huesken-org/go-contact-endpoint
```

On `SIGTERM` or `SIGINT` (Ctrl+C), the service finishes the submissions it is working on before it exits. A second signal stops it immediately. This can take as long as your longest timeout, so make sure it is not killed earlier: for example, `docker stop` only waits 10 seconds by default (change it with `--stop-timeout`). With systemd, set `KillMode=mixed` if you use scripts, otherwise systemd also stops a running script.

## HTML form example

```html
<form method="POST" action="https://your-contact-endpoint.com/contact">
  <input name="name" placeholder="Your name" />
  <input name="email" placeholder="Your email" />
  <textarea name="message"></textarea>
  <button type="submit">Send</button>
</form>
```

All submitted form fields are included in the email body, sorted by name. Both `application/x-www-form-urlencoded` (the HTML default) and `multipart/form-data` (e.g. JavaScript's `FormData`) are supported, up to 10 MB per submission. Uploaded files are not forwarded, the email only mentions their names.

## Spam protection

Spam protection is configured per endpoint with the optional `spam` section. Every check is optional, and only the configured ones are active:

```yaml
endpoints:
  - host: "your-contact-endpoint.com"
    path: "/contact"
    # ...
    spam:
      # Used by all checks without their own reaction. Every check can have its own.
      reaction:
        action: discard
      # The (invisible) form field "website" has been filled
      honeypot:
        field: "website"
      # The Origin header is missing or not in cors_origins
      origin:
        enabled: true
        reaction:
          action: send
          to_email: "spam@your-static-site.com"
      # Any of these rules is violated, all of them are optional
      content:
        max_links: 2 # in all fields together
        blocked_words: ["casino", "seo services"]
        required_fields: ["message"]
        reaction:
          action: send
          to_email: "spam@your-static-site.com"
      # No valid ALTCHA solution has been submitted
      altcha:
        secret: !env ALTCHA_SECRET
        reaction:
          action: discard
          redirect: "https://your-static-site.com/captcha-failed"
      # More than 5 submissions per hour from the same IP
      ip_limit:
        max: 5
        per: 1h
        reaction:
          action: discard
          redirect: "https://your-static-site.com/too-many-messages"
      # The AI model Jev considers it spam.
      # Sends the listed fields to an external service in the US, read the section "Jev" first!
      jev:
        api_key: !env JEV_API_KEY
        fields: ["message"]
        reaction:
          action: send
          to_email: "spam@your-static-site.com"
      # More than 50 messages per day for the whole endpoint
      total_limit:
        max: 50
        per: 24h
        reaction:
          action: discard
          redirect: "https://your-static-site.com/too-many-messages"
```

### Reactions

A reaction consists of two independent settings:

- **`action`** is what happens with the message: `discard` drops it, `send` processes it marked as spam.
- **`redirect`** is where the visitor is redirected to. It is optional, the default is the `success_redirect` of the endpoint, so that the sender does not notice anything.

If processing the message fails, the visitor is redirected to the `error_redirect` of the endpoint, as for any other message.

`send` uses the [action](#actions) of the endpoint by default. To handle spam differently, give the reaction its own action:

```yaml
# Another email address. All email settings are possible, missing ones are taken from the endpoint
# (with a different smtp_host, its port, user and password are not).
reaction:
  action: send
  to_email: "spam@your-static-site.com"

# A script
reaction:
  action: send
  script:
    command: ["/usr/local/bin/handle-spam"]

# Another endpoint
reaction:
  action: send
  webhook:
    url: !env SPAM_WEBHOOK_URL
  redirect: "https://your-static-site.com/spam" # can be combined with every action
```

Emails get `[SPAM]` in front of their subject. Scripts and webhooks get `"spam": true` and the `spam_reason`.

If several checks detect spam, the first one with the action `discard` decides. `send` only applies if none of them does.

All detected spam is logged with its reason and the IP of the sender, but without the message. Real visitors can hit the limits too. With `discard` they would believe that their message has been sent, so set a `redirect` there.

### Notes on the checks

- **`honeypot`** needs a field in your form that humans do not see:

  ```html
  <div style="position:absolute; left:-9999px" aria-hidden="true">
    <input name="website" tabindex="-1" autocomplete="off" />
  </div>
  ```
- **`origin`** also catches real visitors if your site sets `Referrer-Policy: no-referrer`.
- **`content`** only finds whole words and phrases, ignoring case and punctuation: `casino` is found in "CASINO!", but not in "casinos". Links are counted if they start with `http://`, `https://` or `www.`.
- **`altcha`** needs a widget in your form, see [ALTCHA](#altcha).
- **`ip_limit`** treats a whole IPv6 /64 network as one IP.
- **`jev`** sends data to an external service, see [Jev](#jev).
- **`total_limit`** includes messages processed by the `send` action, and can not use that action itself.
- The limits are kept in memory, so they are reset by a restart and not shared between instances.

### ALTCHA

[ALTCHA](https://altcha.org) is a self-hosted captcha without puzzles: the browser of the visitor has to solve a small computing task. No data is sent to third parties.

Host the [widget](https://www.npmjs.com/package/altcha) (version 3) on your site and add it to your form. The challenges come from the same URL that the form is submitted to:

```html
<script async defer src="/altcha.js" type="module"></script>

<form method="POST" action="https://your-contact-endpoint.com/contact">
  <!-- ... -->
  <altcha-widget challenge="https://your-contact-endpoint.com/contact" auto="onsubmit"></altcha-widget>
  <button type="submit">Send</button>
</form>
```

The origin of your site must be in `cors_origins`, and your site must use HTTPS (except on `localhost`).

```yaml
altcha:
  secret: !env ALTCHA_SECRET # at least 16 characters, for example from: openssl rand -hex 32
  cost: 1000                 # optional, difficulty of the challenges (this is the default)
  expires: 10m               # optional, how long a challenge can be used (this is the default)
```

Visitors without JavaScript can not solve the challenge, and every solution is only accepted once. Set a `redirect` to a page that explains this, so that their message is not lost without notice.

### Jev

[Jev](https://typesafe.ai) is an AI model that answers questions about a text with a probability. The `jev` check asks it whether a message is spam.

> **Privacy: by default, this check sends the messages of your visitors to another company.** To avoid that, [host a model yourself](#hosting-the-model-yourself).
>
> - The content of all form fields listed in `fields` is sent to TypeSafe AI, whose service is [hosted in the United States](https://typesafe.ai/legal/privacy-policy). Messages often contain personal data, even if you only send the message field.
> - You are responsible for doing this lawfully. If you have visitors from the EU, this includes telling them about it in your privacy policy, and having a data processing agreement. TypeSafe has [one](https://typesafe.ai/legal/data-processing), which includes the EU standard contractual clauses.
> - TypeSafe states that it does not train models on the input. It does not state a fixed time after which the input is deleted.
> - Do not use this check for forms that ask for sensitive data, such as health information.
>
> This is a summary from December 2026 and not legal advice. The check is off unless you configure it.

To limit what is sent, there is no default for `fields`, only list what is needed to recognize spam. Messages that another check has already found to be spam are not sent. Neither are the names of uploaded files, the IP address or any other information about the visitor.

```yaml
jev:
  api_key: !env JEV_API_KEY
  fields: ["message"]  # the form fields that are sent
  threshold: 0.9       # optional, spam probability (0 to 1) from which on it is spam (this is the default)
  timeout: 5s          # optional (this is the default)
  model: "jev-1.14.0"  # optional (this is the default)
  # optional, a question to which the answer "yes" means spam. Describe what is normal for your site:
  instructions: "Is this message to a bicycle shop spam? Questions from suppliers are not spam."
  # optional, another server with the same API, for example one that you host yourself
  url: "http://localhost:8080"
```

With `url`, the data is sent to that server instead of TypeSafe, and `api_key` is optional. See [below](#hosting-the-model-yourself) for an example.

If Jev can not be reached, is too slow or responds with an error, the message is treated as not being spam, and the problem is logged. The log also contains the probability for every checked message, which helps to find the right `threshold`. As the model can be wrong, prefer the action `send` over `discard`. Only the first 10,000 characters of every field are checked.

#### Hosting the model yourself

Jev itself can not be self-hosted, but there are free models with the same API. They can be run with [ollaya](https://github.com/ollaya-dev/ollaya), so that the messages stay on your server:

```sh
docker run -d --name ollaya --restart unless-stopped \
  -p 127.0.0.1:11435:11435 \
  -e OLLAYA_KEEP_ALIVE=-1 \
  -v ollaya:/home/ollaya/.ollaya \
  ghcr.io/ollaya-dev/ollaya
docker exec ollaya ollaya pull laya:multilingual
```

```yaml
jev:
  url: "http://localhost:11435"
  model: "laya:multilingual"
  fields: ["message"]
  timeout: 30s
  reaction:
    action: send
    to_email: "spam@your-static-site.com"
```

- **Security:** without an API key, everyone who can reach ollaya can use it and delete its models. The command above only makes it available on the same machine (`127.0.0.1`). If other machines need access, set `OLLAYA_API_KEY` for ollaya and the same key as `api_key` here.
- **Timeout:** the first request has to load the model, which can take longer than the default timeout of 5 seconds. The message would then not be checked. `OLLAYA_KEEP_ALIVE=-1` keeps the model loaded afterwards, by default it is unloaded after 5 minutes without requests.
- **Resources:** `laya:multilingual` does not need a GPU. In a test on a PC with 16 CPU threads it needed about 3 GB of memory and 0.2 seconds per message.
- **Quality:** in the same small test with 20 German and English messages, it found all 10 spam messages, but also considered 1 of 10 real messages spam, with a probability of 0.99. So use the action `send`, not `discard`.
- **Other models:** every model needs its own `threshold`, so check the probabilities in the log after changing it.

### Reverse proxy

Behind a reverse proxy, all requests come from the IP of the proxy, so all visitors would share one `ip_limit`. List your proxies (IPs or CIDR ranges), so that their `X-Forwarded-For` header is used:

```yaml
trusted_proxies:
  - "127.0.0.1"
  - "10.0.0.0/8"
```

The proxy must add the client to that header (for nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`).

## CORS

Configure `cors_origins` with the origin(s) of your static site so browsers allow cross-origin form submissions. This alone does not block submissions from other origins, use the `origin` spam check for that.
