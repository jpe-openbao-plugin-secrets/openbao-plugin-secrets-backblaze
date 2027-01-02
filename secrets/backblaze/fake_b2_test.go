// SPDX-License-Identifier: BSD-3-Clause

package backblaze

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/require"
)

const testMaxLease = 24 * time.Hour

type fakeKey struct {
	ID           string   `json:"applicationKeyId"`
	Secret       string   `json:"applicationKey,omitempty"`
	Name         string   `json:"keyName"`
	Capabilities []string `json:"capabilities"`
	Valid        int      `json:"validDurationInSeconds,omitempty"`
	BucketID     string   `json:"bucketId,omitempty"`
	Prefix       string   `json:"namePrefix,omitempty"`
	Expires      int64    `json:"expirationTimestamp,omitempty"`
}

// fakeB2 answers the key calls of the Backblaze API and keeps its keys in memory.
type fakeB2 struct {
	keys          map[string]fakeKey
	made          int
	keyEvents     []string
	accountID     string
	rejectNew     bool // refuse the login of every key made after the first one
	loseCreate    bool
	redirect      bool
	failOnce      map[string]int
	hidden        string // id of a key that is not in the list
	oversizedCall string
	server        sync.Mutex // held while the fake answers as a server
	apiURL        string     // where the login answer sends the next calls
}

func newFakeB2() *fakeB2 {
	return &fakeB2{
		keys: map[string]fakeKey{"key-000": {ID: "key-000", Secret: "secret-000", Name: "engine",
			Capabilities: []string{"writeKeys", "listKeys", "deleteKeys", "listBuckets"}}},
		accountID: "account",
		failOnce:  map[string]int{},
		apiURL:    "https://b2.invalid",
	}
}

// newFakeServer serves a fakeB2 with TLS and returns it with its address and its certificate.
func newFakeServer(t *testing.T) (*fakeB2, string, string) {
	t.Helper()
	f := newFakeB2()
	server := httptest.NewTLSServer(f)
	t.Cleanup(server.Close)
	f.apiURL = server.URL
	return f, server.URL, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
}

func (f *fakeB2) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.server.Lock()
	defer f.server.Unlock()
	f.serve(w, r)
}

// issued counts the keys beside the engine's own.
func (f *fakeB2) issued() int {
	f.server.Lock()
	defer f.server.Unlock()
	return len(f.keys) - 1
}

func (f *fakeB2) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	f.serve(w, r)
	resp := w.Result()
	resp.Request = r
	return resp, nil
}

func (f *fakeB2) serve(w http.ResponseWriter, r *http.Request) {
	call := path.Base(r.URL.Path)
	if call == f.oversizedCall && f.oversizedCall != "" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("x", maxB2ResponseBytes+1)))
		return
	}
	fail := func(status int, code string) {
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"status":%d,"code":%q,"message":%q}`, status, code, code)
	}
	if status, ok := f.failOnce[call]; ok {
		delete(f.failOnce, call)
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "1")
		}
		fail(status, "fails_once")
		return
	}

	var in struct {
		fakeKey
		Start string `json:"startApplicationKeyId"`
		Max   int    `json:"maxKeyCount"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}
	out := func(v any) { _ = json.NewEncoder(w).Encode(v) }

	// Every other call needs the token of a key that holds the right for it.
	needs := map[string]string{"b2_create_key": "writeKeys", "b2_list_keys": "listKeys", "b2_delete_key": "deleteKeys", "b2_list_buckets": "listBuckets"}
	if right, ok := needs[call]; ok && !slices.Contains(f.keys[strings.TrimPrefix(r.Header.Get("Authorization"), "token-")].Capabilities, right) {
		fail(http.StatusUnauthorized, "unauthorized")
		return
	}

	switch call {
	case "b2_authorize_account":
		if f.redirect {
			f.redirect = false
			w.Header().Set("Location", "/b2_authorize_account")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		id, secret, _ := r.BasicAuth()
		if k, ok := f.keys[id]; !ok || k.Secret != secret || (f.rejectNew && id != "key-000") {
			fail(http.StatusUnauthorized, "unauthorized")
			return
		}
		out(map[string]any{"accountId": f.accountID, "authorizationToken": "token-" + id, "apiInfo": map[string]any{
			"storageApi": map[string]any{"apiUrl": f.apiURL, "downloadUrl": f.apiURL}}})
	case "b2_create_key":
		f.made++
		k := in.fakeKey
		k.ID, k.Secret = fmt.Sprintf("key-%03d", f.made), fmt.Sprintf("secret-%03d", f.made)
		if k.Valid > 0 {
			k.Expires = time.Now().Add(time.Duration(k.Valid) * time.Second).UnixMilli()
		}
		f.keys[k.ID] = k
		f.keyEvents = append(f.keyEvents, "create:"+k.ID)
		if f.loseCreate {
			fail(http.StatusBadRequest, "lost_response")
			return
		}
		out(k)
	case "b2_list_buckets":
		out(map[string]any{"buckets": []map[string]any{{"bucketId": "bucket-id", "bucketName": "example-bucket", "bucketType": "allPrivate"}}})
	case "b2_list_keys":
		// Like Backblaze: sorted by id, from the start id on, or from the next one when it is gone.
		found := []fakeKey{}
		for id, k := range f.keys {
			if id >= in.Start && id != f.hidden {
				k.Secret = ""
				found = append(found, k)
			}
		}
		sort.Slice(found, func(i, j int) bool { return found[i].ID < found[j].ID })
		next := ""
		if len(found) > in.Max {
			next, found = found[in.Max].ID, found[:in.Max]
		}
		out(map[string]any{"keys": found, "nextApplicationKeyId": next})
	case "b2_delete_key":
		if _, ok := f.keys[in.ID]; !ok {
			fail(http.StatusBadRequest, "bad_request")
			return
		}
		delete(f.keys, in.ID)
		f.keyEvents = append(f.keyEvents, "delete:"+in.ID)
		out(map[string]any{})
	default:
		fail(http.StatusNotFound, "not_found")
	}
}

// newFakeEnv gives a configured backend whose requests all end in a fakeB2.
func newFakeEnv(t *testing.T) (*fakeB2, func(op logical.Operation, path string, data map[string]any) (*logical.Response, error), *testCloudEnv) {
	t.Helper()
	fake := newFakeB2()
	real := http.DefaultTransport
	http.DefaultTransport = fake
	t.Cleanup(func() { http.DefaultTransport = real })

	b, err := Factory("test")(context.Background(), &logical.BackendConfig{
		System: &logical.StaticSystemView{DefaultLeaseTTLVal: time.Hour, MaxLeaseTTLVal: testMaxLease},
	})
	require.NoError(t, err)
	env := &testCloudEnv{
		ApplicationKeyID: "key-000", ApplicationKey: "secret-000",
		Backend: b, Context: context.Background(), Storage: &logical.InmemStorage{},
	}
	env.AddConfig(t)
	env.AddRole(t)
	return fake, func(op logical.Operation, path string, data map[string]any) (*logical.Response, error) {
		return b.HandleRequest(env.Context, &logical.Request{Operation: op, Path: path, Storage: env.Storage, Data: data})
	}, env
}

func TestB2RequiresHTTPS(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://b2.invalid", nil)
	require.NoError(t, err)
	resp, err := (boundedResponseTransport{base: &fakeB2{}}).RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.ErrorContains(t, err, "HTTPS")
}

func TestB2RefusesRedirect(t *testing.T) {
	fake, _, env := newFakeEnv(t)
	fake.redirect = true
	_, _, err := newB2APIClient(env.Context, env.ApplicationKeyID, env.ApplicationKey, "", "")
	require.Error(t, err)
	require.False(t, fake.redirect)
}

func TestB2ResponseTooLarge(t *testing.T) {
	fake, _, env := newFakeEnv(t)
	fake.oversizedCall = "b2_authorize_account"

	_, err := env.Backend.(*backblazeB2Backend).getB2Client(env.Context, env.Storage)
	require.ErrorContains(t, err, "B2 response exceeds 1 MiB")
}

func TestKeyExpiresAtBackblaze(t *testing.T) {
	for name, tc := range map[string]struct {
		maxTTL int
		want   time.Duration
	}{
		"mount limit without a role limit": {0, testMaxLease},
		"shorter role limit":               {3600, time.Hour},
		"longer role limit":                {7 * 86400, testMaxLease},
	} {
		t.Run(name, func(t *testing.T) {
			fake, do, _ := newFakeEnv(t)
			_, err := do(logical.UpdateOperation, "roles/test-role", map[string]any{"max_ttl": tc.maxTTL})
			require.NoError(t, err)
			resp, err := do(logical.ReadOperation, "creds/test-role", nil)
			require.NoError(t, err)
			require.Equal(t, int(tc.want.Seconds()), fake.keys[resp.Data["application_key_id"].(string)].Valid)
			require.Positive(t, resp.Secret.MaxTTL)
			require.LessOrEqual(t, resp.Secret.MaxTTL, tc.want)
		})
	}
}

func TestRevoke(t *testing.T) {
	for name, tc := range map[string]struct {
		before    func(*fakeB2, string)
		accountID string
		fails     bool
	}{
		"last key of the account":      {before: func(*fakeB2, string) {}},
		"key already gone":             {before: func(f *fakeB2, id string) { delete(f.keys, id) }},
		"expired login":                {before: func(f *fakeB2, _ string) { f.failOnce["b2_list_keys"] = http.StatusUnauthorized }},
		"too many requests":            {before: func(f *fakeB2, _ string) { f.failOnce["b2_delete_key"] = http.StatusTooManyRequests }},
		"other error is not hidden":    {before: func(f *fakeB2, _ string) { f.failOnce["b2_list_keys"] = http.StatusBadRequest }, fails: true},
		"different configured account": {before: func(*fakeB2, string) {}, accountID: "another-account", fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			fake, do, env := newFakeEnv(t)
			resp, err := do(logical.ReadOperation, "creds/test-role", nil)
			require.NoError(t, err)
			id := resp.Data["application_key_id"].(string)
			tc.before(fake, id)
			if tc.accountID != "" {
				fake.accountID = tc.accountID
				env.Backend.(*backblazeB2Backend).reset()
			}
			_, err = env.Backend.HandleRequest(env.Context, &logical.Request{
				Operation: logical.RevokeOperation, Storage: env.Storage, Secret: resp.Secret,
			})
			if tc.fails {
				require.Error(t, err)
				if tc.accountID != "" {
					require.ErrorContains(t, err, "different Backblaze account")
					require.Contains(t, fake.keys, id)
				}
				return
			}
			require.NoError(t, err)
			require.NotContains(t, fake.keys, id)
			require.Contains(t, fake.keys, "key-000")
		})
	}
}

func TestRotateRoot(t *testing.T) {
	for name, tc := range map[string]struct {
		before         func(*fakeB2)
		wantID         string
		retry, keyGone bool
	}{
		"new key replaces the old one": {before: func(*fakeB2) {}, wantID: "key-001"},
		"new key cannot log in":        {before: func(f *fakeB2) { f.rejectNew = true }, wantID: "key-000"},
		"new key cannot be made":       {before: func(f *fakeB2) { f.failOnce["b2_create_key"] = http.StatusBadRequest }, wantID: "key-000"},
		"delete retry succeeds":        {before: func(f *fakeB2) { f.failOnce["b2_delete_key"] = http.StatusBadRequest }, wantID: "key-002", retry: true},
		"already deleted key counts":   {before: func(f *fakeB2) { f.failOnce["b2_delete_key"] = http.StatusBadRequest }, wantID: "key-002", retry: true, keyGone: true},
	} {
		t.Run(name, func(t *testing.T) {
			fake, do, _ := newFakeEnv(t)
			tc.before(fake)
			_, err := do(logical.UpdateOperation, "config/rotate-root", nil)
			if tc.retry {
				require.ErrorContains(t, err, "key-000")
				config, err := do(logical.ReadOperation, "config", nil)
				require.NoError(t, err)
				require.Equal(t, map[string]any{"application_key_id": "key-001", "pending_application_key_id": "key-000"}, config.Data)
				if tc.keyGone {
					delete(fake.keys, "key-000")
				}
				_, err = do(logical.UpdateOperation, "config/rotate-root", nil)
				require.NoError(t, err)
			} else {
				require.Equal(t, tc.wantID == "key-000", err != nil, "error: %v", err)
			}
			require.Len(t, fake.keys, 1)
			require.Contains(t, fake.keys, tc.wantID)

			fake.rejectNew = false
			resp, err := do(logical.ReadOperation, "config", nil)
			require.NoError(t, err)
			require.Equal(t, map[string]any{"application_key_id": tc.wantID}, resp.Data)
			_, err = do(logical.ReadOperation, "creds/test-role", nil)
			require.NoError(t, err)
		})
	}
}

func TestRenewDoesNotOutliveProviderKey(t *testing.T) {
	fake, do, env := newFakeEnv(t)
	_, err := do(logical.UpdateOperation, "roles/test-role", map[string]any{"max_ttl": 60})
	require.NoError(t, err)
	issued, err := do(logical.ReadOperation, "creds/test-role", nil)
	require.NoError(t, err)
	end := time.UnixMilli(fake.keys[issued.Data["application_key_id"].(string)].Expires)
	start := end.Add(-time.Minute).Truncate(time.Second)
	issued.Secret.IssueTime = start
	_, err = do(logical.UpdateOperation, "roles/test-role", map[string]any{"max_ttl": 3600})
	require.NoError(t, err)
	renewStarted := time.Now()
	renewed, err := env.Backend.HandleRequest(env.Context, &logical.Request{
		Operation: logical.RenewOperation, Storage: env.Storage, Secret: issued.Secret,
	})
	require.NoError(t, err)
	remaining := end.Sub(renewStarted)
	require.Greater(t, renewed.Secret.TTL, time.Duration(0))
	require.LessOrEqual(t, renewed.Secret.TTL, remaining)
	lease := renewed.Secret
	ttl, _, err := framework.CalculateTTL(env.Backend.System(), time.Hour, lease.TTL, 0, lease.MaxTTL, 0, start)
	require.NoError(t, err)
	require.LessOrEqual(t, ttl, end.Sub(renewStarted.Truncate(time.Second)))
}

func TestMissingConfig(t *testing.T) {
	_, do, _ := newFakeEnv(t)
	_, err := do(logical.DeleteOperation, "config", nil)
	require.NoError(t, err)
	for _, call := range []struct {
		op   logical.Operation
		path string
	}{{logical.ReadOperation, "creds/test-role"}, {logical.UpdateOperation, "config/rotate-root"}} {
		_, err := do(call.op, call.path, nil)
		require.ErrorContains(t, err, "not configured", call.path)
	}
}

func TestBucketRoleWorksAfterRotateRoot(t *testing.T) {
	fake, do, _ := newFakeEnv(t)
	_, err := do(logical.UpdateOperation, "roles/bucket", map[string]any{"capabilities": "readFiles", "bucket_name": "example-bucket"})
	require.NoError(t, err)
	for _, step := range []string{"before", "after"} {
		resp, err := do(logical.ReadOperation, "creds/bucket", nil)
		require.NoError(t, err, step)
		require.Equal(t, "bucket-id", fake.keys[resp.Data["application_key_id"].(string)].BucketID)
		_, err = do(logical.UpdateOperation, "config/rotate-root", nil)
		require.NoError(t, err, step)
	}
}

func TestRotateRootRefusesTheMasterKey(t *testing.T) {
	fake, do, _ := newFakeEnv(t)
	// The list of keys never holds the master key of the account: it starts at the next one instead.
	fake.hidden = "key-000"
	_, err := do(logical.ReadOperation, "creds/test-role", nil)
	require.NoError(t, err)
	_, err = do(logical.UpdateOperation, "config/rotate-root", nil)
	require.ErrorContains(t, err, "application key")
	require.Equal(t, 1, fake.made)
}

// Fail the configuration write after the WAL has been stored.
type brokenStorage struct {
	logical.Storage
	late bool
}

func (s brokenStorage) Put(ctx context.Context, entry *logical.StorageEntry) error {
	if entry.Key != configStoragePath {
		return s.Storage.Put(ctx, entry)
	}
	if s.late {
		_ = s.Storage.Put(ctx, entry)
	}
	return errors.New("storage refused")
}

func TestRotateRootWhenStoringFails(t *testing.T) {
	for name, tc := range map[string]struct {
		late bool
		want []string
	}{
		"write refused":               {false, []string{"key-000"}},
		"write arrived with an error": {true, []string{"key-000", "key-001"}},
	} {
		t.Run(name, func(t *testing.T) {
			fake, do, env := newFakeEnv(t)
			_, err := env.Backend.HandleRequest(env.Context, &logical.Request{
				Operation: logical.UpdateOperation, Path: "config/rotate-root", Storage: brokenStorage{env.Storage, tc.late},
			})
			require.ErrorContains(t, err, "storage refused")
			require.ElementsMatch(t, tc.want, slices.Collect(maps.Keys(fake.keys)))
			_, err = do(logical.ReadOperation, "creds/test-role", nil)
			require.NoError(t, err)
		})
	}
}

func TestOnlyTheActiveNodeMakesKeys(t *testing.T) {
	for name, state := range map[string]consts.ReplicationState{
		"standby":   consts.ReplicationPerformanceStandby,
		"secondary": consts.ReplicationPerformanceSecondary,
	} {
		for path, op := range map[string]logical.Operation{
			"creds/test-role":    logical.ReadOperation,
			"config/rotate-root": logical.UpdateOperation,
		} {
			t.Run(name+" "+path, func(t *testing.T) {
				fake, do, env := newFakeEnv(t)
				env.Backend.System().(*logical.StaticSystemView).ReplicationStateVal = state
				_, err := do(op, path, nil)
				require.Zero(t, fake.made, "keys made at the provider")
				require.ErrorIs(t, err, logical.ErrReadOnly) // the store sends the call to the active node
			})
		}
	}
}

func TestBlankLimitsAreRefused(t *testing.T) {
	fake, do, _ := newFakeEnv(t)
	for _, field := range []string{"bucket_name", "name_prefix"} {
		for _, blank := range []string{"", " "} {
			data := map[string]any{"capabilities": "readFiles", "bucket_name": "example-bucket"}
			data[field] = blank
			resp, err := do(logical.CreateOperation, "roles/blank", data)
			require.NoError(t, err)
			require.True(t, resp.IsError(), "%s %q was accepted", field, blank)
			require.ErrorContains(t, resp.Error(), field)
		}
	}
	_, err := do(logical.ReadOperation, "creds/blank", nil)
	require.Error(t, err)
	require.Zero(t, fake.made)
}

func TestRotateRootKeepsTheEndDate(t *testing.T) {
	fake, do, _ := newFakeEnv(t)
	root := fake.keys["key-000"]
	root.Expires = time.Now().Add(7 * 24 * time.Hour).UnixMilli()
	fake.keys["key-000"] = root
	_, err := do(logical.UpdateOperation, "config/rotate-root", nil)
	require.NoError(t, err)
	require.Len(t, fake.keys, 1)
	require.InDelta(t, 7*24*3600, fake.keys["key-001"].Valid, 60)
}

func TestRotateRootRefusesALimitedKey(t *testing.T) {
	for name, limit := range map[string]func(*fakeKey){
		"bucket": func(k *fakeKey) { k.BucketID = "bucket-id" },
		"prefix": func(k *fakeKey) { k.Prefix = "reports/" },
	} {
		t.Run(name, func(t *testing.T) {
			fake, do, _ := newFakeEnv(t)
			root := fake.keys["key-000"]
			limit(&root)
			fake.keys["key-000"] = root
			_, err := do(logical.UpdateOperation, "config/rotate-root", nil)
			require.ErrorContains(t, err, "limited to a bucket or a prefix")
			require.Zero(t, fake.made)
		})
	}
}

// pausedB2 answers one call at a time and runs pause after each answer.
type pausedB2 struct {
	sync.Mutex
	fake  *fakeB2
	pause func(call string)
}

func (p *pausedB2) RoundTrip(r *http.Request) (*http.Response, error) {
	p.Lock()
	resp, err := p.fake.RoundTrip(r)
	p.Unlock()
	p.pause(path.Base(r.URL.Path))
	return resp, err
}

func TestReadDuringRotateRoot(t *testing.T) {
	fake, do, env := newFakeEnv(t)
	env.Backend.(*backblazeB2Backend).reset()
	loggedIn, goOn := make(chan struct{}), make(chan struct{})
	var once sync.Once
	http.DefaultTransport = &pausedB2{fake: fake, pause: func(call string) {
		if call == "b2_authorize_account" {
			once.Do(func() { close(loggedIn); <-goOn })
		}
	}}
	read, rotated := make(chan error, 1), make(chan error, 1)
	go func() { _, err := do(logical.ReadOperation, "creds/test-role", nil); read <- err }()
	<-loggedIn
	go func() { _, err := do(logical.UpdateOperation, "config/rotate-root", nil); rotated <- err }()
	time.Sleep(100 * time.Millisecond) // time for a rotation that does not wait for the login
	close(goOn)
	require.NoError(t, <-rotated)
	if err := <-read; err != nil {
		t.Logf("the read during the rotation met the deleted key: %v", err) // the next one must not
	}
	_, err := do(logical.ReadOperation, "creds/test-role", nil)
	require.NoError(t, err)
}

func TestTwoRotationsAtOnce(t *testing.T) {
	fake, do, _ := newFakeEnv(t)
	http.DefaultTransport = &pausedB2{fake: fake, pause: func(string) { time.Sleep(20 * time.Millisecond) }}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if _, err := do(logical.UpdateOperation, "config/rotate-root", nil); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	resp, err := do(logical.ReadOperation, "config", nil)
	require.NoError(t, err)
	require.Equal(t, []string{resp.Data["application_key_id"].(string)}, slices.Collect(maps.Keys(fake.keys)))
}

func TestRotateRootNamesTheKeyItCouldNotDelete(t *testing.T) {
	fake, do, _ := newFakeEnv(t)
	fake.failOnce["b2_delete_key"] = http.StatusBadRequest
	_, err := do(logical.UpdateOperation, "config/rotate-root", nil)
	require.ErrorContains(t, err, "key-000")
	require.NotContains(t, err.Error(), "secret-")
}

func TestRotateRootAfterRestoringPendingKey(t *testing.T) {
	fake, do, _ := newFakeEnv(t)
	fake.failOnce["b2_delete_key"] = http.StatusBadRequest

	_, err := do(logical.UpdateOperation, "config/rotate-root", nil)
	require.ErrorContains(t, err, "key-000")

	config, err := do(logical.ReadOperation, "config", nil)
	require.NoError(t, err)
	require.Equal(t, map[string]any{"application_key_id": "key-001", "pending_application_key_id": "key-000"}, config.Data)

	_, err = do(logical.UpdateOperation, "config", map[string]any{
		"application_key_id": "key-000",
		"application_key":    "secret-000",
	})
	require.NoError(t, err)
	config, err = do(logical.ReadOperation, "config", nil)
	require.NoError(t, err)
	require.Equal(t, "key-000", config.Data["application_key_id"])
	require.Contains(t, fake.keys, "key-000")
	require.Equal(t, "key-001", config.Data["pending_application_key_id"])
	// A replacement for a dead active key is accepted and keeps the deletion record.
	for _, id := range []string{"other", "key-000"} {
		_, err = do(logical.UpdateOperation, "config", map[string]any{"application_key_id": id})
		require.NoError(t, err)
		config, err = do(logical.ReadOperation, "config", nil)
		require.NoError(t, err)
		require.Equal(t, "key-001", config.Data["pending_application_key_id"])
	}
	resp, err := do(logical.DeleteOperation, "config", nil)
	require.NoError(t, err)
	require.ErrorContains(t, resp.Error(), "pending")

	_, err = do(logical.UpdateOperation, "config/rotate-root", nil)
	require.NoError(t, err)
	require.NotContains(t, fake.keys, "key-001")
	createSuccessor := slices.Index(fake.keyEvents, "create:key-002")
	deleteInUse := slices.Index(fake.keyEvents, "delete:key-000")
	require.GreaterOrEqual(t, createSuccessor, 0)
	require.GreaterOrEqual(t, deleteInUse, 0)
	require.Less(t, createSuccessor, deleteInUse)

	issued, err := do(logical.ReadOperation, "creds/test-role", nil)
	require.NoError(t, err)
	require.NotEmpty(t, issued.Data["application_key_id"])
	require.Contains(t, fake.keys, issued.Data["application_key_id"])
	config, err = do(logical.ReadOperation, "config", nil)
	require.NoError(t, err)
	require.Equal(t, map[string]any{"application_key_id": "key-002"}, config.Data)
}

func TestRollbackRotation(t *testing.T) {
	fake, do, env := newFakeEnv(t)
	fake.loseCreate = true
	http.DefaultTransport = &pausedB2{fake: fake, pause: func(call string) {
		if call == "b2_create_key" {
			ids, err := framework.ListWAL(env.Context, env.Storage)
			require.NoError(t, err)
			require.Len(t, ids, 1)
		}
	}}
	_, err := do(logical.UpdateOperation, "config/rotate-root", nil)
	require.Error(t, err)
	require.Contains(t, fake.keys, "key-001")
	require.NotEqual(t, fake.keys["key-000"].Name, fake.keys["key-001"].Name)
	rollback := func() {
		resp, err := env.Backend.HandleRequest(env.Context, &logical.Request{
			Operation: logical.RollbackOperation, Storage: env.Storage, Data: map[string]any{"immediate": true},
		})
		require.NoError(t, err)
		require.Nil(t, resp)
	}
	rollback()
	require.NotContains(t, fake.keys, "key-001")
	require.Contains(t, fake.keys, "key-000")

	fake.loseCreate = false
	env.Storage = brokenStorage{env.Storage, true}
	_, err = do(logical.UpdateOperation, "config/rotate-root", nil)
	require.ErrorContains(t, err, "storage refused")
	pending := fake.keys["key-000"]
	pending.Name = fake.keys["key-002"].Name
	fake.keys[pending.ID] = pending
	rollback()
	require.Contains(t, fake.keys, "key-002")
	require.Contains(t, fake.keys, "key-000")
	ids, err := framework.ListWAL(env.Context, env.Storage)
	require.NoError(t, err)
	require.Empty(t, ids)
}

func TestUnknownFieldsAreRefused(t *testing.T) {
	for path, data := range map[string]map[string]any{
		"roles/new": {"capabilities": "readFiles", "buckte_name": "example-bucket"},
		"config":    {"application_key_id": "key-001", "application_key": "secret-001", "aplication_key": "x"},
	} {
		t.Run(path, func(t *testing.T) {
			_, do, _ := newFakeEnv(t)
			before, err := do(logical.ReadOperation, path, nil)
			require.NoError(t, err)
			resp, err := do(logical.CreateOperation, path, data)
			require.NoError(t, err)
			require.True(t, resp.IsError(), "the write was accepted")
			require.Regexp(t, "buckte_name|aplication_key", resp.Error().Error())
			after, err := do(logical.ReadOperation, path, nil)
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
	for path, op := range map[string]logical.Operation{
		"config/rotate-root": logical.UpdateOperation,
		"config":             logical.ReadOperation,
		"roles/test-role":    logical.ReadOperation,
		"creds/reader":       logical.ReadOperation,
		"roles/":             logical.ListOperation,
	} {
		t.Run(path, func(t *testing.T) {
			fake, do, _ := newFakeEnv(t)
			made := fake.made
			resp, err := do(op, path, map[string]any{"tll": "5m"})
			require.NoError(t, err)
			require.ErrorContains(t, resp.Error(), "tll")
			require.Equal(t, made, fake.made, "a key was made")
		})
	}
	for _, path := range []string{"config", "roles/test-role"} {
		_, do, _ := newFakeEnv(t)
		resp, err := do(logical.DeleteOperation, path, map[string]any{"typo": true})
		require.NoError(t, err)
		require.ErrorContains(t, resp.Error(), "typo")
		after, err := do(logical.ReadOperation, path, nil)
		require.NoError(t, err)
		require.NotNil(t, after)
	}
}
