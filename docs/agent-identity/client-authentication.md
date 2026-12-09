# Client authentication

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Implemented in
[mayflower/dex#18](https://github.com/mayflower/dex/issues/18).

Dex authenticates OAuth 2.0 clients ([RFC 6749 §2.3](https://www.rfc-editor.org/rfc/rfc6749.html#section-2.3))
in one shared component, `server/clientauth`. The token endpoint and the device
authorization endpoints use it; new authentication methods (for example
`private_key_jwt`) and protected endpoints (for example introspection) plug into
the same component instead of parsing credentials themselves.

## Supported methods

| Method | How the client presents it | Result |
| --- | --- | --- |
| `client_secret_basic` | HTTP `Authorization: Basic` header with the URL-encoded client ID and secret | Confidential client authenticated |
| `client_secret_post` | `client_id` and `client_secret` form parameters | Confidential client authenticated |
| `none` | `client_id` form parameter only | Public client **identified**, not authenticated |

The component returns the resolved client, the method used and whether the
client was *authenticated*. Only a confidential client that proved possession
of its secret is authenticated. A public client is never authenticated, even
when it presents a secret that matches its registration: it cannot keep that
secret confidential.

Each grant declares what it requires:

| Grant / endpoint | Requirement |
| --- | --- |
| `client_credentials` | Authenticated confidential client |
| `authorization_code`, `refresh_token`, `password`, `token-exchange` | Authenticated confidential client, or an identified public client |
| ID-JAG issuance (`token-exchange` with `requested_token_type=…id-jag`) | Authenticated confidential client |
| `device_code` polling | None (the device code identifies the request) |
| `/device/code`, device callback | Authenticated confidential client, or an identified public client |

## Behaviour changes

The following requests were accepted by earlier Dex versions and are now
rejected.

| Request | Before | Now | Configuration correction |
| --- | --- | --- | --- |
| A client registered **without** `public: true` and **without** a secret sends only `client_id` (or an empty `client_secret`) | Accepted: the empty registered secret matched the empty supplied secret | `401 invalid_client` | Mark the client `public: true` if it cannot keep a secret, or give it a secret and send it |
| Credentials in the `Authorization: Basic` header **and** a `client_secret` form parameter | Basic header silently won | `400 invalid_request` | Send the secret in one place only |
| `Authorization: Basic` names one client and the `client_id` form parameter another | Basic header silently won | `400 invalid_request` | Send one client identifier |
| A credential parameter (`client_id`, `client_secret`, …) is repeated | First value used | `400 invalid_request` | Send each parameter once |
| A malformed `Authorization: Basic` header together with form credentials | Header ignored, form credentials used | `400 invalid_request` | Fix or drop the header |
| `client_assertion` / `client_assertion_type` parameters, possibly alongside a secret | Ignored | `401 invalid_client` until an assertion method is configured | Drop the assertion parameters or wait for `private_key_jwt` support |
| A public client that has a registered secret uses `client_credentials` with that secret | `400 unauthorized_client` from the grant | `401 invalid_client` from the shared authentication phase | Register a confidential client for service use |

Error responses never echo credential values. Storage failures while resolving
a client return `500 server_error` and never fall back to treating the client as
public.
