/*
Copyright 2026 maeshinshin.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package decryption

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keys"
	sopsjson "github.com/getsops/sops/v3/stores/json"
)

const plain = `{"kind":"HTTPRoute","metadata":{"name":"web"},` +
	`"spec":{"hostnames":["one.example.com","two.example.com"],"empty":{},"none":[]},` +
	`"stringData":{"user":"admin@example.com","password":"correct horse"},` +
	`"data":{"replicas":3,"ratio":1.5,"on":true}}`

type encrypted struct {
	Manifest json.RawMessage `json:"manifest"`
	Sops     json.RawMessage `json:"sops"`
}

// seal encrypts manifest the way the sops CLI does, one key group per element of groups.
func seal(t *testing.T, manifest string, groups ...sops.KeyGroup) encrypted {
	t.Helper()
	dataKey := make([]byte, 32)
	_, _ = rand.Read(dataKey)
	for _, g := range groups {
		for _, k := range g {
			if err := k.EncryptIfNeeded(dataKey); err != nil {
				t.Fatal(err)
			}
		}
	}
	return sealWith(t, manifest, dataKey, groups...)
}

// sealWith is seal with master keys that already hold dataKey.
func sealWith(t *testing.T, manifest string, dataKey []byte, groups ...sops.KeyGroup) encrypted {
	t.Helper()
	store := sopsjson.NewStore(&config.JSONStoreConfig{})
	branches, err := store.LoadPlainFile([]byte(`{"manifest":` + manifest + `}`))
	if err != nil {
		t.Fatal(err)
	}
	tree := sops.Tree{Branches: branches, Metadata: sops.Metadata{
		KeyGroups:        groups,
		EncryptedRegex:   "^(data|stringData|hostnames)$",
		MACOnlyEncrypted: true,
		LastModified:     time.Now().UTC(),
		Version:          "3.13.3",
	}}
	if _, err := tree.Encrypt(dataKey, aes.NewCipher()); err != nil {
		t.Fatal(err)
	}
	out, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatal(err)
	}
	var e encrypted
	if err := json.Unmarshal(out, &e); err != nil {
		t.Fatal(err)
	}
	return e
}

func ageGroup(t *testing.T, recipients ...string) sops.KeyGroup {
	t.Helper()
	g := make(sops.KeyGroup, 0, len(recipients))
	for _, r := range recipients {
		k, err := sopsage.MasterKeyFromRecipient(r)
		if err != nil {
			t.Fatal(err)
		}
		g = append(g, keys.MasterKey(k))
	}
	return g
}

func newAge(t *testing.T) *age.X25519Identity {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func decrypt(e encrypted, k Keys) ([]byte, error) {
	return Decrypt(context.Background(), e.Manifest, e.Sops, k)
}

func jsonEqual(got []byte, want string) bool {
	var g, w any
	return json.Unmarshal(got, &g) == nil && json.Unmarshal([]byte(want), &w) == nil && reflect.DeepEqual(g, w)
}

func assertPlain(t *testing.T, got []byte, err error, want string) {
	t.Helper()
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !jsonEqual(got, want) {
		t.Fatalf("got %s, want %s", got, want)
	}
}

// secretText matches the plaintext of the tests, key files, and any run long enough to be ciphertext or a key.
var secretText = regexp.MustCompile(`example\.com|correct horse|ENC\[|AGE-|age1|PGP [A-Z]+-----|[A-Za-z0-9+/=]{20,}`)

// assertNoSecretText is part of every failing case: no error text contains the
// plaintext, the key or the ciphertext.
func assertNoSecretText(t *testing.T, e *Error) {
	t.Helper()
	if text := fmt.Sprintf("%v %+v", e, *e); secretText.MatchString(text) {
		t.Fatalf("error text leaks: %s", text)
	}
}

func assertKind(t *testing.T, got []byte, err error, kind Kind) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("got error %v and result %q, want %s", err, got, kind)
	}
	if e.Kind != kind || got != nil || errors.Unwrap(e) != nil {
		t.Fatalf("got %s (%v) and result %q, want %s", e.Kind, e, got, kind)
	}
	assertNoSecretText(t, e)
	return e
}

func TestAgeDecrypt(t *testing.T) {
	id := newAge(t)
	other := newAge(t)
	pq, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	e := seal(t, plain, ageGroup(t, id.Recipient().String()))
	if strings.Contains(string(e.Manifest), "one.example.com") {
		t.Fatal("test input is not encrypted")
	}
	var sorted any
	if err := json.Unmarshal(e.Manifest, &sorted); err != nil {
		t.Fatal(err)
	}
	resorted := e
	resorted.Manifest, _ = json.Marshal(sorted)

	tests := []struct {
		name string
		in   encrypted
		keys string
	}{
		{"age decrypts strings, integers, floats and booleans to their types", e, id.String()},
		{"same result when object keys are re-sorted", resorted, id.String()},
		{"post-quantum age key", seal(t, plain, ageGroup(t, pq.Recipient().String())), pq.String()},
		{"second identity in the file matches", e, other.String() + "\n" + id.String() + "\n"},
		{"identities file with comments, blank lines and CRLF", e,
			"# created: 2026-01-01T00:00:00Z\r\n# public key: " + id.Recipient().String() + "\r\n" +
				id.String() + "\r\n\r\n# end\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decrypt(tt.in, Keys{Age: []byte(tt.keys)})
			assertPlain(t, got, err, plain)
		})
	}
}

func TestAgeKeyRefused(t *testing.T) {
	id := newAge(t)
	e := seal(t, plain, ageGroup(t, id.Recipient().String()))
	const plugin = "AGE-PLUGIN-YUBIKEY-1QQPQXZ4Z"

	tests := []struct {
		name string
		keys string
		kind Kind
	}{
		{"age plugin identity is refused", plugin, KindKey},
		{"age plugin identity beside a good one is refused", id.String() + "\n" + plugin, KindKey},
		{"SSH private key is refused", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n", KindKey},
		{"empty key", "", KindKey},
		{"comments only", "# nothing\n", KindKey},
		{"malformed key", "AGE-SECRET-KEY-1NOTAKEY", KindKey},
		{"no identity matches", newAge(t).String(), KindDecrypt},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decrypt(e, Keys{Age: []byte(tt.keys)})
			_ = assertKind(t, got, err, tt.kind)
		})
	}
}
