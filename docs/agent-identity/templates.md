# Custom templates

Dex renders its pages from Go templates in `web/templates`. A custom theme
replaces them with its own files from `frontend.dir` (a directory with
`templates/`, `static/` and `themes/<theme>/`). This fork passes new data to
two templates. A theme copied from upstream Dex keeps working, but its
approval page leaves out what the user is approving.

Changed against upstream
([c38a23cb](https://github.com/dexidp/dex/commit/c38a23cb687da4bbd5db3496ecdc521e53821146)):

| File | Change |
| --- | --- |
| `web/templates/approval.html` | Shows the API resource and its permissions, the device warning and the facts about unregistered clients; posts `client_version` |
| `web/templates/totp_verify.html` | Shows the TOTP setup key below the QR code |
| `server/templates/templates.go` | New fields for both templates |

No other template changed. Go templates ignore data they do not use, so an
old template renders without errors. It simply does not show the new
fields.

## approval.html

The approval (consent) page receives these fields. The first five existed
upstream.

| Field | Type | Meaning |
| --- | --- | --- |
| `.User` | string | The signed-in user's name |
| `.Client` | string | The client's name. For a Client ID Metadata Document client, the host of its client ID |
| `.AuthReqID` | string | The authorization request; post it as `req` |
| `.Scopes` | []string | Descriptions of the requested identity scopes (`profile`, `email`, `groups`, `offline_access`) |
| `.ReqPath` | string | The request path |
| `.Resource` | *ApprovalResource | The API the client asks access to; nil for a plain OpenID Connect request |
| `.MetadataClient` | *ApprovalClient | Set when the client is not registered but identified by a Client ID Metadata Document |
| `.Device` | bool | The request authorizes a device (device flow) |

`ApprovalResource`:

| Field | Type | Meaning |
| --- | --- | --- |
| `.ID` | string | The resource identifier |
| `.Name` | string | The resource's configured name; may be empty |
| `.Scopes` | []string | The requested resource scopes |
| `.Offline` | bool | The client asks to keep this access with a refresh token (`offline_access`). It is then not in `.Scopes` of the page |
| `.Details` | []ApprovalDetail | RFC 9396 authorization details, each with `.Type`, `.Actions` ([]string) and `.Identifier` ([rar.md](rar.md#consent)) |

`ApprovalClient`:

| Field | Type | Meaning |
| --- | --- | --- |
| `.Host` | string | The host of the client ID URL |
| `.RedirectHost` | string | The host the authorization response is sent to |
| `.RedirectScheme` | string | The redirect URI's scheme when it is not `https`; empty otherwise |
| `.Loopback` | bool | The response goes to a loopback address on the user's device |
| `.DeclaredName` | string | The document's `client_name`. Self-declared, not verified |
| `.Version` | string | The document version the page shows; post it as `client_version` |

### Required for security

A page without these fields lets users approve what they cannot see.

- **`.Resource`.** Without it, a request for API access shows only the
  identity scopes, or "has not requested any personal information". The user
  grants API permissions and offline access without seeing them
  ([resources.md](resources.md#interactive-authorization)).
- **`.Device`.** The warning is the defense against remote phishing of device
  codes (RFC 8628 §5.4). Without it the user approves a device login
  someone else started ([device-flow.md](device-flow.md#phishing)).
- **`.MetadataClient`.** The user decides on the client ID's host and on
  where the response goes. Without it the page does not show the redirect
  host, the non-`https` scheme or the loopback warning that the MCP
  authorization profile requires
  ([client-metadata.md](client-metadata.md#consent)).
- **`client_version`.** Without the hidden field, Dex cannot tell whether the
  document changed while the page was shown, so it refuses the approval of a
  metadata client with an error page. Registered clients are not affected.

Keep the deny form posting `approval=rejected`. Dex then redirects
`access_denied` to the client.

### Snippets

From the shipped `web/templates/approval.html`. The device warning:

```html
{{ if .Device }}
<div class="dex-error-box">
  You are authorizing a device: <strong>{{ .Client }}</strong> on a device
  asks for access to your account. Continue only if you started this
  yourself, on a device that is in your possession. If someone sent you
  this link or code, cancel.
</div>
{{ end }}
```

The unregistered client:

```html
{{ with .MetadataClient }}
<div class="dex-subtle-text">
  This application is not registered with this server. It is identified by
  <strong>{{ .Host }}</strong>{{ if .DeclaredName }}, and calls itself
  &ldquo;{{ .DeclaredName }}&rdquo; (not verified){{ end }}.
  The result is sent to <strong>{{ .RedirectHost }}</strong>{{ if .RedirectScheme }}
  over <strong>{{ .RedirectScheme }}</strong>, not https{{ end }}.
</div>
{{ if .Loopback }}
<div class="dex-subtle-text">
  Warning: the result is sent to a program on this device, not to a website.
  Any program running on this device can receive it. Only continue if you
  started this application yourself.
</div>
{{ end }}
{{ end }}
```

The identity scopes, followed by the resource. The `else if not .Resource`
keeps the "no personal information" line off API requests:

```html
{{ if .Scopes }}
<div class="dex-subtle-text">{{ .Client }} would like to:</div>
<ul class="dex-list">
  {{ range $scope := .Scopes }}<li>{{ $scope }}</li>{{ end }}
</ul>
{{ else if not .Resource }}
<div class="dex-subtle-text">{{ .Client }} has not requested any personal information</div>
{{ end }}
{{ with .Resource }}
<div class="dex-subtle-text">{{ $.Client }} would like to access {{ if .Name }}{{ .Name }} ({{ .ID }}){{ else }}{{ .ID }}{{ end }} with these permissions:</div>
<ul class="dex-list">
  {{ range $scope := .Scopes }}<li>{{ $scope }}</li>{{ end }}
  {{ range $d := .Details }}
  <li>{{ range $i, $a := $d.Actions }}{{ if $i }}, {{ end }}{{ $a }}{{ end }} on {{ $d.Type }} &ldquo;{{ $d.Identifier }}&rdquo; only</li>
  {{ end }}
  {{ if .Offline }}<li>Keep this access while you are not signed in</li>{{ end }}
</ul>
{{ end }}
```

The approve form, with the document version:

```html
<form method="post">
  <input type="hidden" name="req" value="{{ .AuthReqID }}"/>
  {{ with .MetadataClient }}<input type="hidden" name="client_version" value="{{ .Version }}"/>{{ end }}
  <input type="hidden" name="approval" value="approve">
  <button type="submit" class="dex-btn theme-btn--success">
    <span class="dex-btn-text">Grant Access</span>
  </button>
</form>
```

The shipped template also sets `data-*` attributes (`data-device-warning`,
`data-resource`, …). Dex's tests read them; a theme does not need them.

## totp_verify.html

| Field | Type | Meaning |
| --- | --- | --- |
| `.SetupKey` | string | The TOTP secret in text form, set during enrollment next to `.QRCode`, for users who cannot scan the code |

Optional. Without it, enrollment works only by scanning the QR code.

```html
{{ if .SetupKey }}
<p>Can't scan it? Enter this key in your authenticator app instead:</p>
<p style="text-align: center;"><code id="totp-setup-key">{{ .SetupKey }}</code></p>
{{ end }}
```
