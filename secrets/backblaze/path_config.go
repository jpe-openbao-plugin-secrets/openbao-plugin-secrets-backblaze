// SPDX-License-Identifier: BSD-3-Clause

package backblaze

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const configStoragePath = "config"

type backblazeB2Config struct {
	ApplicationKeyId        string `json:"application_key_id"`
	ApplicationKey          string `json:"application_key"`
	PendingApplicationKeyID string `json:"pending_application_key_id,omitempty"`
	Address                 string `json:"address,omitempty"`
	CACert                  string `json:"ca_cert,omitempty"`
}

// Define the CRU functions for the config path
func (b *backblazeB2Backend) pathConfigCRUD() *framework.Path {
	return &framework.Path{
		Pattern:         "config",
		HelpSynopsis:    "Configure the Backblaze B2 connection.",
		HelpDescription: "Store the Backblaze B2 application key id and secret. Both values are required; reads return the active key id and any pending deletion id.",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: "backblaze",
			OperationSuffix: "configuration",
		},

		Fields: map[string]*framework.FieldSchema{
			"application_key_id": {
				Type:        framework.TypeString,
				Description: "The Backblaze B2 application key id",
				Required:    true,
				DisplayAttrs: &framework.DisplayAttributes{
					Name:      "Application Key ID",
					Sensitive: false,
				},
			},
			"application_key": {
				Type:        framework.TypeString,
				Description: "The Backblaze B2 application key",
				Required:    true,
				DisplayAttrs: &framework.DisplayAttributes{
					Name:      "Application Key",
					Sensitive: true,
				},
			},
			"address": {
				Type:        framework.TypeString,
				Description: "Base URL of the Backblaze B2 API, when it is not the public one: https, without user, query, fragment, percent sign or dot segment. A change needs application_key in the same request.",
			},
			"ca_cert": {
				Type:        framework.TypeString,
				Description: "PEM certificates to trust for the API instead of the system's. Optional. A change needs application_key in the same request.",
			},
		},

		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.pathConfigRead,
				Summary:  "Read the Backblaze B2 configuration.",
				DisplayAttrs: &framework.DisplayAttributes{
					OperationVerb: "read",
				},
				Responses: map[int][]framework.Response{
					http.StatusOK: {{
						Description: "The configured application key id.",
						Fields: map[string]*framework.FieldSchema{
							"application_key_id":         {Type: framework.TypeString, Description: "Backblaze B2 application key id"},
							"pending_application_key_id": {Type: framework.TypeString, Description: "Backblaze B2 application key id awaiting deletion"},
							"address":                    {Type: framework.TypeString, Description: "Base URL of the Backblaze B2 API, when one is set"},
							"ca_cert":                    {Type: framework.TypeString, Description: "PEM certificates trusted for the API, when set"},
						},
					}},
					http.StatusNoContent: {{Description: "No configuration is stored."}},
				},
			},
			logical.CreateOperation: &framework.PathOperation{
				Callback: b.pathConfigWrite,
				Summary:  "Create the Backblaze B2 configuration.",
				DisplayAttrs: &framework.DisplayAttributes{
					OperationVerb: "create",
				},
				Responses: map[int][]framework.Response{
					http.StatusNoContent: {{Description: "The configuration was created."}},
				},
				ForwardPerformanceStandby:   true,
				ForwardPerformanceSecondary: true,
			},
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.pathConfigWrite,
				Summary:  "Update the Backblaze B2 configuration.",
				DisplayAttrs: &framework.DisplayAttributes{
					OperationVerb: "update",
				},
				Responses: map[int][]framework.Response{
					http.StatusNoContent: {{Description: "The configuration was updated."}},
				},
				ForwardPerformanceStandby:   true,
				ForwardPerformanceSecondary: true,
			},
			logical.DeleteOperation: &framework.PathOperation{
				Callback: b.pathConfigDelete,
				Summary:  "Delete the Backblaze B2 configuration.",
				DisplayAttrs: &framework.DisplayAttributes{
					OperationVerb: "delete",
				},
				Responses: map[int][]framework.Response{
					http.StatusNoContent: {{Description: "The configuration was deleted."}},
				},
				ForwardPerformanceStandby:   true,
				ForwardPerformanceSecondary: true,
			},
		},
		ExistenceCheck: b.pathConfigExistenceCheck,
	}
}
func (b *backblazeB2Backend) pathConfigExistenceCheck(ctx context.Context, req *logical.Request, _ *framework.FieldData) (bool, error) {
	out, err := req.Storage.Get(ctx, req.Path)
	if err != nil {
		return false, fmt.Errorf("existence check failed: %w", err)
	}

	return out != nil, nil
}

// Read the current configuration
func (b *backblazeB2Backend) pathConfigRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if resp := refuseUnknownFields(req, d); resp != nil {
		return resp, nil
	}
	config, err := b.getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	if config == nil {
		return nil, nil
	}

	data := map[string]any{"application_key_id": config.ApplicationKeyId}
	if config.PendingApplicationKeyID != "" {
		data["pending_application_key_id"] = config.PendingApplicationKeyID
	}
	if config.Address != "" {
		data["address"] = config.Address
	}
	if config.CACert != "" {
		data["ca_cert"] = config.CACert
	}
	return &logical.Response{Data: data}, nil
}

// Update the configuration
func (b *backblazeB2Backend) pathConfigWrite(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	if resp := refuseUnknownFields(req, data); resp != nil {
		return resp, nil
	}

	b.lock.Lock()
	defer b.lock.Unlock()

	createOperation := req.Operation == logical.CreateOperation
	err := logical.WithTransaction(ctx, req.Storage, func(s logical.Storage) error {
		config, err := b.getConfig(ctx, s)
		if err != nil {
			return err
		}

		if config == nil {
			if !createOperation {
				return errors.New("config not found during update operation")
			}
			config = new(backblazeB2Config)
		}

		stored := *config
		activeID := config.ApplicationKeyId
		if applicationKeyID, ok := data.GetOk("application_key_id"); ok {
			config.ApplicationKeyId = applicationKeyID.(string)
		}

		if applicationKey, ok := data.GetOk("application_key"); ok {
			config.ApplicationKey = applicationKey.(string)
		}
		if config.ApplicationKeyId != activeID && config.ApplicationKeyId == config.PendingApplicationKeyID {
			// The active key must not remain queued for deletion; the key it replaces takes that place.
			config.PendingApplicationKeyID = activeID
		}

		if address, ok := data.GetOk("address"); ok {
			config.Address = address.(string)
		}
		if caCert, ok := data.GetOk("ca_cert"); ok {
			config.CACert = caCert.(string)
		}

		if config.ApplicationKeyId == "" || config.ApplicationKey == "" {
			return errors.New("both application_key_id and application_key must be set")
		}
		config.Address = strings.TrimSuffix(config.Address, "/")
		// The login appends its path to the address: a query, a fragment or a dot segment, also an escaped one, would change where it
		// goes, and a user would show in every config read.
		if u, err := url.Parse(config.Address); config.Address != "" && (err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
			strings.ContainsAny(config.Address, "?#%") || strings.TrimSuffix(u.JoinPath().Path, "/") != u.Path) {
			return errors.New("address has to be an https:// URL without user, query, fragment, percent sign or dot segment")
		}
		if _, err := certPool(config.CACert); err != nil {
			return err
		}
		if _, ok := data.GetOk("application_key"); !ok && (config.Address != stored.Address || config.CACert != stored.CACert) {
			return errors.New("a change of address or ca_cert needs application_key in the same request")
		}

		entry, err := logical.StorageEntryJSON(configStoragePath, config)
		if err != nil {
			return err
		}

		return s.Put(ctx, entry)
	})
	if err != nil {
		return nil, err
	}

	// reset the client so the next invocation will pick up the new configuration
	b.client = nil
	b.accountID = ""

	return nil, nil
}

func (b *backblazeB2Backend) pathConfigDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if resp := refuseUnknownFields(req, d); resp != nil {
		return resp, nil
	}
	b.lock.Lock()
	defer b.lock.Unlock()

	config, err := b.getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if config != nil && config.PendingApplicationKeyID != "" {
		return logical.ErrorResponse("finish pending rotation before deleting config"), nil
	}
	err = req.Storage.Delete(ctx, configStoragePath)

	if err == nil {
		b.client = nil
		b.accountID = ""
	}

	return nil, err
}

func (b *backblazeB2Backend) getConfig(ctx context.Context, s logical.Storage) (*backblazeB2Config, error) {
	entry, err := s.Get(ctx, configStoragePath)
	if err != nil {
		return nil, fmt.Errorf("error reading mount configuration: %w", err)
	}

	if entry == nil {
		return nil, nil
	}

	config := new(backblazeB2Config)
	if err := entry.DecodeJSON(&config); err != nil {
		return nil, fmt.Errorf("error reading root configuration: %w", err)
	}

	return config, nil
}
