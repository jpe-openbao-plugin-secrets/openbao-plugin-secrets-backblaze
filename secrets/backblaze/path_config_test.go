// SPDX-License-Identifier: BSD-3-Clause

package backblaze

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	applicationKeyID = "invented-key-id"
	applicationKey   = "invented-key"
)

func TestConfig(t *testing.T) {
	b, reqStorage := getTestBackend(t)

	t.Run("Test Configuration", func(t *testing.T) {

		t.Run("Create Configuration - empty", func(t *testing.T) {
			err := testConfigCreate(b, reqStorage, map[string]any{
				"application_key_id": "",
				"application_key":    "",
			})
			assert.Error(t, err)
		})

		t.Run("Create Configuration - empty application key", func(t *testing.T) {
			err := testConfigCreate(b, reqStorage, map[string]any{
				"application_key_id": applicationKeyID,
				"application_key":    "",
			})
			assert.Error(t, err)
		})

		t.Run("Create Configuration - empty application key id", func(t *testing.T) {
			err := testConfigCreate(b, reqStorage, map[string]any{
				"application_key_id": "",
				"application_key":    applicationKey,
			})
			assert.Error(t, err)
		})

		t.Run("Create Configuration - pass", func(t *testing.T) {
			err := testConfigCreate(b, reqStorage, map[string]any{
				"application_key_id": applicationKeyID,
				"application_key":    applicationKey,
			})
			assert.NoError(t, err)
		})

		t.Run("Read Configuration - pass", func(t *testing.T) {
			err := testConfigRead(b, reqStorage, map[string]any{
				"application_key_id": applicationKeyID,
			})
			assert.NoError(t, err)
		})

		t.Run("Update Configuration - pass", func(t *testing.T) {
			err := testConfigUpdate(b, reqStorage, map[string]any{
				"application_key_id": "updated_application_key_id",
				"application_key":    "updated_application_key",
			})
			assert.NoError(t, err)
		})

		t.Run("Read Updated Configuration - pass", func(t *testing.T) {
			err := testConfigRead(b, reqStorage, map[string]any{
				"application_key_id": "updated_application_key_id",
			})
			assert.NoError(t, err)
		})

		t.Run("Update Configuration - address that is no plain https URL", func(t *testing.T) {
			for _, address := range []string{
				"http://b2.invalid", "https://", "https://b2.invalid?q=1", "https://b2.invalid?", "https://b2.invalid#f", "https://b2.invalid#",
				"https://b2.invalid/a/../b", "https://b2.invalid/%2e%2e/x", "https://user:password@b2.invalid",
			} {
				assert.ErrorContains(t, testConfigUpdate(b, reqStorage, map[string]any{"address": address}), "https:// URL", address)
			}
		})

		t.Run("Update Configuration - ca_cert that holds more than certificates", func(t *testing.T) {
			_, _, caCert := newFakeServer(t)
			for _, bad := range []string{"no certificate", " ", "text before\n" + caCert, caCert + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("no key")}))} {
				assert.ErrorContains(t, testConfigUpdate(b, reqStorage, map[string]any{"ca_cert": bad}), "PEM certificates")
			}
		})

		t.Run("Update Configuration - address and ca_cert", func(t *testing.T) {
			_, _, caCert := newFakeServer(t)
			assert.NoError(t, testConfigUpdate(b, reqStorage, map[string]any{"address": "https://b2.invalid/", "ca_cert": caCert, "application_key": "updated_application_key"}))
			assert.NoError(t, testConfigRead(b, reqStorage, map[string]any{
				"application_key_id": "updated_application_key_id", "address": "https://b2.invalid", "ca_cert": caCert,
			}))
			// ca_cert replaces the system's certificates: the pool holds that certificate only.
			only := x509.NewCertPool()
			only.AppendCertsFromPEM([]byte(caCert))
			pool, err := certPool(caCert)
			assert.NoError(t, err)
			assert.True(t, pool.Equal(only))
		})

		t.Run("Update Configuration - empty address and ca_cert clear both", func(t *testing.T) {
			assert.NoError(t, testConfigUpdate(b, reqStorage, map[string]any{"address": "", "ca_cert": "", "application_key": "updated_application_key"}))
			assert.NoError(t, testConfigRead(b, reqStorage, map[string]any{"application_key_id": "updated_application_key_id"}))
		})

		t.Run("Delete Configuration - pass", func(t *testing.T) {
			err := testConfigDelete(b, reqStorage)
			assert.NoError(t, err)
		})
	})
}

func TestConfigAddressChangeNeedsTheKey(t *testing.T) {
	b, s := getTestBackend(t)
	_, address, caCert := newFakeServer(t)
	require.NoError(t, testConfigCreate(b, s, map[string]any{
		"application_key_id": "key-000", "application_key": "secret-000", "address": address, "ca_cert": caCert,
	}))
	_, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.CreateOperation, Path: "roles/t", Storage: s, Data: map[string]any{"capabilities": "listFiles"},
	})
	require.NoError(t, err)
	// Every httptest TLS server has the same certificate, so ca_cert holds for this one too.
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the new address got a request") }))
	defer other.Close()

	for _, change := range []map[string]any{{"address": other.URL}, {"address": ""}, {"ca_cert": ""}, {"address": other.URL, "application_key_id": "key-001"}} {
		assert.ErrorContains(t, testConfigUpdate(b, s, change), "needs application_key", change)
		assert.NoError(t, testConfigRead(b, s, map[string]any{"application_key_id": "key-000", "address": address, "ca_cert": caCert}))
		if change["address"] == other.URL {
			_, err := b.HandleRequest(context.Background(), &logical.Request{Operation: logical.ReadOperation, Path: "creds/t", Storage: s})
			assert.NoError(t, err)
		}
	}
	// The stored values sent again are no change.
	assert.NoError(t, testConfigUpdate(b, s, map[string]any{"address": address + "/", "ca_cert": caCert}))
	assert.NoError(t, testConfigUpdate(b, s, map[string]any{"address": other.URL, "application_key": "secret-000"}))
}

func TestConfigExistenceCheck(t *testing.T) {
	b, s := getTestBackend(t)
	req := &logical.Request{Path: configStoragePath, Storage: s}

	exists, err := b.pathConfigExistenceCheck(context.Background(), req, nil)
	require.NoError(t, err)
	require.False(t, exists)

	require.NoError(t, testConfigCreate(b, s, map[string]any{
		"application_key_id": applicationKeyID,
		"application_key":    applicationKey,
	}))

	exists, err = b.pathConfigExistenceCheck(context.Background(), req, nil)
	require.NoError(t, err)
	require.True(t, exists)
}

func testConfigCreate(b logical.Backend, s logical.Storage, d map[string]any) error {
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.CreateOperation,
		Path:      configStoragePath,
		Data:      d,
		Storage:   s,
	})
	if err != nil {
		return err
	}

	if resp != nil && resp.IsError() {
		return resp.Error()
	}
	return nil
}

func testConfigDelete(b logical.Backend, s logical.Storage) error {
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.DeleteOperation,
		Path:      configStoragePath,
		Storage:   s,
	})
	if err != nil {
		return err
	}

	if resp != nil && resp.IsError() {
		return resp.Error()
	}
	return nil
}

func testConfigUpdate(b logical.Backend, s logical.Storage, d map[string]any) error {
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      configStoragePath,
		Data:      d,
		Storage:   s,
	})
	if err != nil {
		return err
	}

	if resp != nil && resp.IsError() {
		return resp.Error()
	}
	return nil
}

func testConfigRead(b logical.Backend, s logical.Storage, expected map[string]any) error {
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      configStoragePath,
		Storage:   s,
	})
	if err != nil {
		return err
	}

	if resp == nil && expected == nil {
		return nil
	}

	if resp.IsError() {
		return resp.Error()
	}

	if len(expected) != len(resp.Data) {
		return fmt.Errorf("read data mismatch (expected %d values, got %d)", len(expected), len(resp.Data))
	}

	for k, expectedV := range expected {
		actualV, ok := resp.Data[k]

		if !ok {
			return fmt.Errorf(`expected data["%s"] = %v but was not included in read output"`, k, expectedV)
		} else if expectedV != actualV {
			return fmt.Errorf(`expected data["%s"] = %v, instead got %v"`, k, expectedV, actualV)
		}
	}

	return nil
}
