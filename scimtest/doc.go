// Package scimtest helps test SCIM plugins and endpoints.
//
// TestPlugin checks that a plugin keeps the contract the gateway relies on,
// and replays against it the requests that Microsoft Entra ID, Okta and
// OneLogin send:
//
//	func TestPlugin(t *testing.T) {
//		scimtest.TestPlugin(t, func(t *testing.T) plugin.Plugin {
//			return myplugin.New("myplugin") // empty for each check
//		})
//	}
//
// RunClientFixtures replays those requests against any SCIM endpoint, and
// MemoryPlugin is an in-memory plugin for tests and prototypes.
//
// The request sequences in clients/ are transcribed from the vendors'
// documentation and test suites; each file names its source, and
// clients/INDEX.md lists them.
package scimtest
