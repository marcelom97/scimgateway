# Authentication

A backend is mounted with an `auth.Authenticator`, which decides who may call it. Package `auth` has fixed credentials: `auth.Basic`, `auth.Bearer`, `auth.Tokens`. For everything else you write your own. This page says what identity providers ask for, and what your authenticator can do.

## What identity providers ask for

As of December 2026 they are leaving fixed credentials for OAuth 2.0 with short-lived tokens:

| Who | What |
| --- | --- |
| [Entra ID](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/enterprise-apps/app-gallery-user-provisioning-requirements.md) | An application in the gallery needs client credentials or, as Microsoft recommends, [workload identity federation](https://github.com/AzureAD/SCIMReferenceCode/blob/master/Workload-Identity-Federation-for-SCIM-Provisioning.md). Basic authentication and long-lived bearer tokens are not accepted there. |
| [Okta](https://help.okta.com/en-us/content/topics/apps/apps_app_integration_wizard_scim.htm) | Basic authentication, a token in a header, or OAuth 2.0. [Client credentials](https://developer.okta.com/docs/release-notes/2026/) are generally available since release 2026.44. |
| [IPSIE](https://github.com/openid/ipsie-scim-al/blob/main/draft-openid-ipsie-al-scim-profile.md), a draft of the OpenID Foundation | OAuth 2.0 client credentials with a signed JWT in place of a secret, and tokens with the scope `scim`. |

`auth.Bearer` is still right for a first test, and for an integration that is yours alone.

## Two parts

1. **A token endpoint** gives the provider an access token that is good for an hour or so. It checks a client secret, or a JWT that the provider signed (RFC 7523). It belongs to your application or to an authorization server you use. The gateway has none.
2. **An authenticator** checks that access token on every SCIM request.

[`examples/jwt-auth`](../examples/jwt-auth/main.go) has both: [`token.go`](../examples/jwt-auth/token.go) is the endpoint, for a secret and for workload identity federation with Entra ID, [`keyset.go`](../examples/jwt-auth/keyset.go) fetches the keys of a provider, and [`jwt.go`](../examples/jwt-auth/jwt.go) is the authenticator. It is an example to copy from. It keeps its clients in memory, and has not been tried against Entra ID or Okta themselves.

If you write the endpoint yourself, know that Entra ID can be set to send the client's secret in the header, in the body, or in both. Its guide for workload identity federation and its page on SCIM differ in what they show as the audience, so compare with the value that the customer's portal shows. A JWT from the provider is not made for your endpoint alone: it is good wherever the same workload identity is trusted, so ask customers to register one for your service only.

The provider does not look into the access token. If the token endpoint is yours, you choose what the token is and how it is signed, so you can use the post-quantum signature ML-DSA today, as the example does. Such a token has more than 6,000 characters: try it with your provider and your proxies first.

## What an authenticator can answer

| What happened | Return | The client gets |
| --- | --- | --- |
| No credentials | `auth.ErrUnauthenticated` | 401 with the challenges of `Schemes` |
| A token that is wrong or has expired | `*auth.Refusal` with a challenge that says `error="invalid_token"` | 401 with that challenge |
| A good token without the scope | `*auth.Refusal` with the kind `auth.ErrForbidden` and `error="insufficient_scope"` | 403 with that challenge |
| The keys or the introspection endpoint cannot be reached | `scim.ErrUnavailable`, or `scim.RetryAfter` with a time | 503, and the provider tries again |
| Too many attempts | `scim.RetryAfter` with `scim.ErrRateLimited` | 429 |
| Anything else | Any error | 401 |

The text of an error is logged and not sent. The one exception is the `Detail` of a `*scim.Error` with a 403, 503 or 429, so write nothing there that a stranger may not know. This is the end of the authenticator in `examples/jwt-auth`:

<!-- from examples/jwt-auth/jwt.go -->
```go
	if !slices.Contains(strings.Fields(c.Scope), scope) {
		return auth.Principal{}, &auth.Refusal{
			Kind:       auth.ErrForbidden,
			Challenges: []string{challenge + `, error="insufficient_scope", scope="` + scope + `"`},
			Cause:      fmt.Errorf("%s has the scope %q", c.Subject, c.Scope),
		}
	}
```

## What an authenticator can check

Each of these but introspection has a small authenticator in [`authenticators_test.go`](../authenticators_test.go) or in `examples/jwt-auth`, so it stays possible.

| Kind | What it uses |
| --- | --- |
| A JWT as bearer token | The `Authorization` header |
| Introspection (RFC 7662) | The same, and `r.Context()` for the call |
| DPoP (RFC 9449) | `r.Method`, `Options.BaseURL` with `r.URL.EscapedPath()` for the URL, and the headers. A nonce goes into `Header` of an `*auth.Refusal`. To send one with a successful response, wrap the gateway in a middleware. |
| A token bound to a certificate (RFC 8705) | `r.TLS.PeerCertificates`. If a proxy ends TLS, it has to pass the certificate on, and to remove that header from what clients send. |
| A signature over the request (RFC 9421) | The body, read with a limit of your own. Set `r.Body` to what you read. |

## Rules for tokens

- **You choose the algorithm,** never the header of the token.
- **Check the expiry, the audience and the issuer,** and require each of them to be there.
- **Keys change without notice.** Keep the keys of an issuer by their `kid`. Fetch them again for a `kid` you do not know, and not more often than once in a while, because anybody can invent one. If you cannot fetch them, that is `scim.ErrUnavailable`; use the ones you have for a while, and not for ever. `KeySet` in the example does this.
- **Do not fetch an address that a customer typed in.** It could be one inside your network. Ask for the issuer, check that it is one of the provider's, and make the address from it. Do not follow redirects.
- **Tell your tokens apart.** If a key signs more than access tokens, a token for something else must not open the SCIM endpoint. The type `at+jwt` ([RFC 9068](https://www.rfc-editor.org/info/rfc9068/)) says that a JWT is an access token.
- **Change over without an outage:** `auth.AnyOf(yours, auth.Bearer(old))` accepts both until the provider has moved.
- **Tenants:** put the tenant into `auth.Principal`. `MountPerCaller` then picks the backend, and `auth.ForTenant` keeps a token out of another tenant's mount.

The documents under `/ServiceProviderConfig`, `/Schemas` and `/ResourceTypes` are public. No authenticator is asked for them.
