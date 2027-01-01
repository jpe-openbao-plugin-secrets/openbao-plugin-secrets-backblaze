// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"os"

	"github.com/hashicorp/go-hclog"
	"github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-backblaze/secrets/backblaze"
	"github.com/openbao/openbao/api/v2"
	"github.com/openbao/openbao/sdk/v2/plugin"
)

// version is set by the release build.
var version string

func main() {
	logger := hclog.New(&hclog.LoggerOptions{})
	apiClientMeta := &api.PluginAPIClientMeta{}
	flags := apiClientMeta.FlagSet()
	if err := flags.Parse(os.Args[1:]); err != nil {
		logger.Error("parse plugin flags", "error", err)
		os.Exit(2)
	}

	tlsConfig := apiClientMeta.GetTLSConfig()
	tlsProviderFunc := api.VaultPluginTLSProvider(tlsConfig)

	err := plugin.ServeMultiplex(&plugin.ServeOpts{
		BackendFactoryFunc: backblaze.Factory(version),
		TLSProviderFunc:    tlsProviderFunc,
	})
	if err != nil {
		logger.Error("plugin shutting down", "error", err)
		os.Exit(1)
	}
}
