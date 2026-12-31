// SPDX-License-Identifier: BSD-3-Clause

package backblaze

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/sdk/v2/physical/inmem"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testRoleName      = "test-role"
	testKeyNamePrefix = "test-"
	testBucketName    = "test-bucket"
	testNamePrefix    = "test-file-"
	testTTL           = int64(120)
	testMaxTTL        = int64(3600)
)

var (
	testApplicationKeyCapabilities = []string{"listFiles", "readFiles", "writeFiles"}
)

func TestRole(t *testing.T) {
	b, s := getTestBackend(t)

	err := testConfigCreate(b, s, map[string]any{
		"application_key_id": applicationKeyID,
		"application_key":    applicationKey,
	})
	assert.NoError(t, err)

	t.Run("List All Roles", func(t *testing.T) {
		for i := 1; i <= 10; i++ {
			_, err := testTokenRoleCreate(t, b, s,
				testRoleName+strconv.Itoa(i),
				map[string]any{
					"capabilities": testApplicationKeyCapabilities,
					"ttl":          testTTL,
					"max_ttl":      testMaxTTL,
				})
			require.NoError(t, err)
		}

		resp, err := testTokenRoleList(t, b, s)
		require.NoError(t, err)
		require.Len(t, resp.Data["keys"].([]string), 10)
	})

	t.Run("Create User Role - pass", func(t *testing.T) {
		resp, err := testTokenRoleCreate(t, b, s, testRoleName, map[string]any{
			"capabilities":    testApplicationKeyCapabilities,
			"key_name_prefix": testKeyNamePrefix,
			"bucket_name":     testBucketName,
			"name_prefix":     testNamePrefix,
			"ttl":             testTTL,
			"max_ttl":         testMaxTTL,
		})

		require.Nil(t, err)
		require.Nil(t, resp.Error())
		require.Nil(t, resp)
	})

	t.Run("Create User Role - fail on invalid capabilities", func(t *testing.T) {
		typeValues := map[string]any{
			"Empty capability": "",
		}
		for d, v := range typeValues {
			t.Run(d, func(t *testing.T) {
				resp, err := testTokenRoleCreate(t, b, s, testRoleName, map[string]any{
					"capabilities": v,
					"ttl":          testTTL,
					"max_ttl":      testMaxTTL,
				})

				require.Nil(t, err)
				require.NotNil(t, resp)
				require.NotNil(t, resp.Error())
			})
		}
	})

	t.Run("Create User Role - fail on name prefix without bucket name", func(t *testing.T) {
		typeValues := map[string]any{
			"Empty bucket name": "",
		}
		for d, v := range typeValues {
			t.Run(d, func(t *testing.T) {
				resp, err := testTokenRoleCreate(t, b, s, testRoleName, map[string]any{
					"capabilities": testApplicationKeyCapabilities,
					"name_prefix":  testNamePrefix,
					"bucket_name":  v,
					"ttl":          testTTL,
					"max_ttl":      testMaxTTL,
				})

				require.Nil(t, err)
				require.NotNil(t, resp)
				require.NotNil(t, resp.Error())
			})
		}

	})

	t.Run("Read User Role - existing", func(t *testing.T) {
		resp, err := testTokenRoleRead(t, b, s, testRoleName)

		require.Nil(t, err)
		require.NotNil(t, resp)
		require.Nil(t, resp.Error())
		require.Equal(t, resp.Data["capabilities"], testApplicationKeyCapabilities)
		require.Equal(t, resp.Data["key_name_prefix"], testKeyNamePrefix)
		require.Equal(t, resp.Data["bucket_name"], testBucketName)
		require.Equal(t, resp.Data["name_prefix"], testNamePrefix)
	})

	t.Run("Read User Role - non existent", func(t *testing.T) {
		resp, err := testTokenRoleRead(t, b, s, "non-existent-role")

		require.Nil(t, err)
		require.Nil(t, resp)
	})

	t.Run("Update User Role", func(t *testing.T) {
		resp, err := testTokenRoleUpdate(t, b, s, testRoleName, map[string]any{
			"ttl":     "1m",
			"max_ttl": "5h",
		})

		require.Nil(t, err)
		require.Nil(t, resp.Error())
		require.Nil(t, resp)
	})

	t.Run("Re-read User Role - existing", func(t *testing.T) {
		resp, err := testTokenRoleRead(t, b, s, testRoleName)

		require.Nil(t, err)
		require.Nil(t, resp.Error())
		require.NotNil(t, resp)
		require.Equal(t, resp.Data["capabilities"], testApplicationKeyCapabilities)
		require.Equal(t, resp.Data["key_name_prefix"], testKeyNamePrefix)
		require.Equal(t, resp.Data["bucket_name"], testBucketName)
		require.Equal(t, resp.Data["name_prefix"], testNamePrefix)
		require.Equal(t, float64(60), resp.Data["ttl"])
		require.Equal(t, float64(18000), resp.Data["max_ttl"])
	})

	t.Run("Delete User Role", func(t *testing.T) {
		_, err := testTokenRoleDelete(t, b, s, testRoleName)

		require.NoError(t, err)
		resp, err := testTokenRoleRead(t, b, s, testRoleName)
		require.NoError(t, err)
		require.Nil(t, resp)
	})
}

type roleDeleteStorage struct {
	logical.Storage
	b *backblazeB2Backend
}

func (s roleDeleteStorage) Delete(ctx context.Context, key string) error {
	if s.b.lock.TryLock() {
		s.b.lock.Unlock()
		return errors.New("role delete bypassed the writer lock")
	}
	return s.Storage.Delete(ctx, key)
}

func TestRoleDeleteHoldsWriterLock(t *testing.T) {
	b, s := getTestBackend(t)
	_, err := testTokenRoleDelete(t, b, roleDeleteStorage{s, b}, testRoleName)
	require.NoError(t, err)
}

func TestLiteralPrefix(t *testing.T) {
	b, s := getTestBackend(t)
	_, err := testTokenRoleCreate(t, b, s, testRoleName, map[string]any{
		"capabilities": testApplicationKeyCapabilities,
		"bucket_name":  testBucketName,
		"name_prefix":  "reports ",
	})
	require.NoError(t, err)
	resp, err := testTokenRoleRead(t, b, s, testRoleName)
	require.NoError(t, err)
	require.Equal(t, "reports ", resp.Data["name_prefix"])
}

func TestRoleListStartsAfterCursor(t *testing.T) {
	b, s := getTestBackend(t)
	for _, name := range []string{"alpha", "bravo", "charlie"} {
		_, err := testTokenRoleCreate(t, b, s, name, map[string]any{"capabilities": testApplicationKeyCapabilities})
		require.NoError(t, err)
	}

	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ListOperation,
		Path:      "roles/",
		Data:      map[string]any{"after": "alpha", "limit": 1},
		Storage:   s,
	})
	require.NoError(t, err)
	require.Equal(t, []string{"bravo"}, resp.Data["keys"])
}

func TestConcurrentRoleWritesPreserveFields(t *testing.T) {
	b, _ := getTestBackend(t)
	physicalStorage, err := inmem.NewInmem(nil, hclog.NewNullLogger())
	require.NoError(t, err)
	s := logical.NewLogicalStorage(physicalStorage)
	if _, ok := s.(logical.TransactionalStorage); !ok {
		t.Fatal("test storage does not support transactions")
	}
	_, err = testTokenRoleCreate(t, b, s, testRoleName, map[string]any{"capabilities": testApplicationKeyCapabilities})
	require.NoError(t, err)

	start := make(chan struct{})
	results := make(chan struct {
		resp *logical.Response
		err  error
	}, 2)
	var wg sync.WaitGroup
	for _, data := range []map[string]any{
		{"key_name_prefix": "left-"},
		{"bucket_name": "right-bucket"},
	} {
		wg.Add(1)
		go func(data map[string]any) {
			defer wg.Done()
			<-start
			resp, err := b.HandleRequest(context.Background(), &logical.Request{
				Operation: logical.UpdateOperation,
				Path:      "roles/" + testRoleName,
				Data:      data,
				Storage:   s,
			})
			results <- struct {
				resp *logical.Response
				err  error
			}{resp: resp, err: err}
		}(data)
	}
	close(start)
	wg.Wait()
	close(results)
	for result := range results {
		require.NoError(t, result.err)
		require.Nil(t, result.resp)
	}

	resp, err := testTokenRoleRead(t, b, s, testRoleName)
	require.NoError(t, err)
	require.Equal(t, "left-", resp.Data["key_name_prefix"])
	require.Equal(t, "right-bucket", resp.Data["bucket_name"])
}

// Utility function to create a role while, returning any response (including errors).
func testTokenRoleCreate(t *testing.T, b *backblazeB2Backend, s logical.Storage, roleName string, d map[string]any) (*logical.Response, error) {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "roles/" + roleName,
		Data:      d,
		Storage:   s,
	})
	if err != nil {
		return nil, err
	}

	return resp, nil
}

// Utility function to update a role while, returning any response (including errors).
func testTokenRoleUpdate(t *testing.T, b *backblazeB2Backend, s logical.Storage, roleName string, d map[string]any) (*logical.Response, error) {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "roles/" + roleName,
		Data:      d,
		Storage:   s,
	})
	if err != nil {
		return nil, err
	}

	if resp != nil && resp.IsError() {
		t.Fatal(resp.Error())
	}
	return resp, nil
}

// Utility function to read a role and return any errors.
func testTokenRoleRead(t *testing.T, b *backblazeB2Backend, s logical.Storage, vRole string) (*logical.Response, error) {
	t.Helper()

	return b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "roles/" + vRole,
		Storage:   s,
	})
}

// Utility function to list roles and return any errors.
func testTokenRoleList(t *testing.T, b *backblazeB2Backend, s logical.Storage) (*logical.Response, error) {
	t.Helper()
	return b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ListOperation,
		Path:      "roles/",
		Storage:   s,
	})
}

// Utility function to delete a role and return any errors.
func testTokenRoleDelete(t *testing.T, b *backblazeB2Backend, s logical.Storage, vRole string) (*logical.Response, error) {
	t.Helper()
	return b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.DeleteOperation,
		Path:      "roles/" + vRole,
		Storage:   s,
	})
}
