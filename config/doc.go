// Package config holds the gateway's configuration: the base URL, port and
// TLS of the built-in server, request limits, StrictPluginErrors, and
// per-plugin authentication matched to plugins by name.
//
// Authentication can instead be given with the plugin, through
// scimgateway.Gateway.RegisterPluginWithAuth, which needs no entry here.
package config
