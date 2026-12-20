package plugin

import (
	"net/http"
	"strings"

	"github.com/marcelom97/scimgateway/auth"
)

// PerPluginAuthMiddleware creates middleware that applies authentication per plugin
// based on the plugin name extracted from the request path (/{plugin}/...).
// Discovery endpoints are always public, see isDiscoveryRequest.
func PerPluginAuthMiddleware(manager *Manager) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Extract plugin name from path: /{plugin}/...
			path := strings.TrimPrefix(r.URL.Path, "/")
			parts := strings.SplitN(path, "/", 2)

			if len(parts) == 0 {
				// No plugin in path, continue without auth
				next.ServeHTTP(w, r)
				return
			}

			pluginName := parts[0]

			// Get authenticator for this plugin
			authenticator, hasAuth := manager.GetAuthenticator(pluginName)

			if !hasAuth {
				// No auth configured for this plugin, allow request
				next.ServeHTTP(w, r)
				return
			}

			if len(parts) == 2 && isDiscoveryRequest(r.Method, parts[1]) {
				next.ServeHTTP(w, r)
				return
			}

			// Apply authentication for this plugin
			authHandler := auth.Middleware(authenticator)(next)
			authHandler.ServeHTTP(w, r)
		})
	}
}

// isDiscoveryRequest reports whether a request reads one of the SCIM discovery
// endpoints. Clients need these before they can authenticate: RFC 7643 section 5
// says authenticationSchemes should be accessible without prior authentication.
// The match is exact so that nothing else under the plugin becomes public:
// the three endpoints, and a schema or resource type by id.
func isDiscoveryRequest(method, endpoint string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}

	switch endpoint {
	case "ServiceProviderConfig", "ResourceTypes", "Schemas":
		return true
	}

	// A schema or resource type by id, and nothing deeper
	for _, prefix := range []string{"ResourceTypes/", "Schemas/"} {
		if id, ok := strings.CutPrefix(endpoint, prefix); ok && id != "" && !strings.Contains(id, "/") {
			return true
		}
	}
	return false
}
