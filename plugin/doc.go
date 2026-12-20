// Package plugin defines Plugin, the interface between the gateway and a
// backend, and the registry and per-plugin authentication the gateway uses.
//
// A plugin implements the methods of Plugin for users and groups, returns
// the scim package's resource types and errors, and is registered with
// scimgateway.Gateway.RegisterPluginWithAuth. The plugin guide,
// PLUGIN_DEVELOPMENT.md, describes the contract, and scimtest.TestPlugin
// checks it.
package plugin
