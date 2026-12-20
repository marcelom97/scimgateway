// Package scimgateway adds SCIM 2.0 (RFC 7643, RFC 7644) endpoints to a Go
// application. A plugin connects the gateway to a backend, such as a database
// or a directory; the gateway handles the protocol: filters, PATCH, bulk,
// search, ETags, discovery and errors.
//
// A plugin implements plugin.Plugin. Register it with its authenticator,
// initialize the gateway, and serve it:
//
//	gw := scimgateway.New(&config.Config{
//		Gateway: config.GatewayConfig{BaseURL: "https://scim.example.com"},
//	})
//	if err := gw.RegisterPluginWithAuth(myplugin.New("hr"), auth.NewBearerAuthenticator(token)); err != nil {
//		log.Fatal(err)
//	}
//	if err := gw.Initialize(); err != nil {
//		log.Fatal(err)
//	}
//	http.Handle("/", gw) // /hr/Users, /hr/Groups, /hr/Schemas, ...
//
// Start runs a server of its own instead, and Shutdown stops it.
//
// Package scimtest checks a plugin against the gateway's contract and the
// requests Microsoft Entra ID, Okta and OneLogin send.
package scimgateway
