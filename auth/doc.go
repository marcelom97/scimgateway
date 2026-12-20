// Package auth authenticates SCIM requests: Basic and Bearer authenticators,
// a MultiAuthenticator that accepts any of several, and the middleware the
// gateway runs before a plugin's endpoints.
//
// An Authenticator accepts or refuses a request. The built-in ones, and one
// that implements PrincipalAuthenticator, also name the caller; the
// middleware stores that Principal in the request context, and plugins read
// it with FromContext:
//
//	func (p *Plugin) CreateUser(ctx context.Context, user *scim.User) (*scim.User, error) {
//		if caller, ok := auth.FromContext(ctx); ok {
//			p.audit.Log("create", user.UserName, "by", caller.Subject)
//		}
//		...
//	}
//
// An authenticator that implements SchemeProvider describes its scheme in
// 401 challenges and in ServiceProviderConfig.
package auth
