// SPDX-License-Identifier: BSD-3-Clause

package backblaze

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	b2client "github.com/Backblaze/blazer/b2"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

type backblazeB2Backend struct {
	*framework.Backend

	client    *b2client.Client
	accountID string

	// lock guards client and config changes, and serializes role updates.
	lock sync.Mutex
}

// Factory returns a configured instance of the B2 backend
func Factory(version string) logical.Factory {
	return func(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
		b := backend(version)
		if err := b.Setup(ctx, conf); err != nil {
			return nil, err
		}

		b.Logger().Info("Plugin successfully initialized")
		return b, nil
	}
}

// Backend returns a configured B2 backend
func backend(version string) *backblazeB2Backend {
	var b backblazeB2Backend

	b.Backend = &framework.Backend{
		Help: "The B2 secrets backend provisions API keys for the Backblaze B2 service",
		PathsSpecial: &logical.Paths{
			SealWrapStorage: []string{
				"config",
				"roles/*",
			},
		},
		Paths: []*framework.Path{
			// path_config.go
			// ^config
			b.pathConfigCRUD(),

			// path_config_rotate.go
			// ^config/rotate-root
			b.pathConfigRotate(),

			// path_roles.go
			// ^roles (LIST)
			b.pathRoles(),
			// ^roles/<role>
			b.pathRolesCRUD(),

			// path_credentials.go
			// ^creds/<role>
			b.pathCredentials(),
		},
		Secrets: []*framework.Secret{
			b.b2ApplicationsKey(),
		},
		WALRollback: b.rollbackRotation,
		BackendType: logical.TypeLogical,
		Invalidate:  b.invalidate,
	}

	if version != "" {
		b.Backend.RunningVersion = fmt.Sprintf("v%s", version)
	}

	b.client = (*b2client.Client)(nil)

	return &b
}

// refuseUnknownFields gives an error response that names every field the path does not know, or nil.
func refuseUnknownFields(req *logical.Request, d *framework.FieldData) *logical.Response {
	var unknown []string
	for field := range req.Data {
		if d.Schema[field] == nil {
			unknown = append(unknown, field)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	slices.Sort(unknown)
	return logical.ErrorResponse("refused, unknown fields: %s", strings.Join(unknown, ", "))
}

func (b *backblazeB2Backend) reset() {
	b.lock.Lock()
	defer b.lock.Unlock()
	b.client = nil
	b.accountID = ""
}

func (b *backblazeB2Backend) invalidate(_ context.Context, key string) {
	if key == configStoragePath {
		b.reset()
	}
}
