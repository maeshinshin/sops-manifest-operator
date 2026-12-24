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

// Package decryption turns a SOPS-encrypted manifest into plaintext JSON.
package decryption

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keys"
	"github.com/getsops/sops/v3/logging"
	sopsjson "github.com/getsops/sops/v3/stores/json"
)

// sops logs file content in some warnings. SetOutput is safe for concurrent use.
func init() {
	for _, l := range logging.Loggers {
		l.SetOutput(io.Discard)
	}
}

// Keys is the key material a manifest may be decrypted with.
type Keys struct {
	Age        []byte // identities file, one per line
	PGP        []byte // armored private keys, one or more blocks
	Passphrase []byte // for PGP, optional
}

// Kind says which part of a decryption failed.
type Kind string

// The kinds of Error.
const (
	KindKey      Kind = "KindKey"      // key material unusable
	KindDecrypt  Kind = "KindDecrypt"  // file cannot be decrypted with it
	KindManifest Kind = "KindManifest" // result is not usable
)

// Error carries a fixed sentence and nothing from the underlying failure,
// whose text may quote plaintext, keys or ciphertext.
type Error struct {
	Kind    Kind
	Message string
	Path    string
}

func (e *Error) Error() string {
	if e.Path == "" {
		return e.Message
	}
	return e.Message + ": " + e.Path
}

// unwrapFunc returns the data key held by a master key, or nil.
type unwrapFunc func(keys.MasterKey) []byte

// Decrypt returns the plaintext JSON of the manifest object.
func Decrypt(ctx context.Context, manifest, metadata []byte, material Keys) (plaintext []byte, failure error) {
	// sops panics on a value labelled type:bytes, which anyone can write without a key.
	defer func() {
		if recover() != nil {
			plaintext, failure = nil, &Error{Kind: KindDecrypt, Message: "the file is malformed"}
		}
	}()
	if ctx.Err() != nil {
		return nil, &Error{Kind: KindDecrypt, Message: "decryption was cancelled"}
	}
	unwrappers, err := unwrappersFor(material)
	if err != nil {
		return nil, err
	}

	// Only these two fields: anything else sharing a name with an encrypted one would fail.
	in, err := json.Marshal(map[string]json.RawMessage{"manifest": manifest, "sops": metadata})
	if err != nil {
		return nil, &Error{Kind: KindDecrypt, Message: "the manifest or its sops metadata is not JSON"}
	}
	store := sopsjson.NewStore(&config.JSONStoreConfig{})
	tree, err := store.LoadEncryptedFile(in)
	if err != nil {
		return nil, &Error{Kind: KindDecrypt, Message: "the sops metadata cannot be read"}
	}
	if len(tree.Metadata.KeyGroups) != 1 {
		return nil, &Error{Kind: KindDecrypt, Message: "exactly one sops key group is supported"}
	}
	dataKey := dataKeyFrom(tree.Metadata.KeyGroups[0], unwrappers)
	if dataKey == nil {
		return nil, &Error{Kind: KindDecrypt, Message: "the key cannot decrypt the data key of this file"}
	}
	// The MAC is not compared: the API server reorders object keys, so it would fail on intact files.
	if _, err := tree.Decrypt(dataKey, aes.NewCipher()); err != nil {
		return nil, &Error{Kind: KindDecrypt, Message: "a value cannot be decrypted; it was edited, moved or left in plaintext"}
	}
	return emit(store, tree.Branches[0])
}

func unwrappersFor(material Keys) ([]unwrapFunc, error) {
	var unwrappers []unwrapFunc
	if len(material.Age) > 0 {
		unwrap, err := ageUnwrapper(material.Age)
		if err != nil {
			return nil, err
		}
		unwrappers = append(unwrappers, unwrap)
	}
	if len(material.PGP) > 0 {
		unwrap, err := pgpUnwrapper(material.PGP, material.Passphrase)
		if err != nil {
			return nil, err
		}
		unwrappers = append(unwrappers, unwrap)
	}
	if len(unwrappers) == 0 {
		return nil, &Error{Kind: KindKey, Message: "no key was given"}
	}
	return unwrappers, nil
}

func dataKeyFrom(group sops.KeyGroup, unwrappers []unwrapFunc) []byte {
	for _, k := range group {
		for _, unwrap := range unwrappers {
			if dataKey := unwrap(k); dataKey != nil {
				return dataKey
			}
		}
	}
	return nil
}

func emit(store *sopsjson.Store, branch sops.TreeBranch) ([]byte, error) {
	for _, item := range branch {
		if item.Key != "manifest" {
			continue
		}
		object, ok := item.Value.(sops.TreeBranch)
		if !ok {
			break
		}
		if path, message := unusable(object, ""); message != "" {
			return nil, &Error{Kind: KindManifest, Message: message, Path: path}
		}
		out, err := store.EmitPlainFile(sops.TreeBranches{object})
		if err != nil {
			return nil, &Error{Kind: KindManifest, Message: "the decrypted manifest cannot be written as JSON"}
		}
		return out, nil
	}
	return nil, &Error{Kind: KindManifest, Message: "the manifest is not an object"}
}

// unusable finds the first value that must not be applied.
func unusable(value any, path string) (string, string) {
	switch v := value.(type) {
	case sops.TreeBranch:
		for _, item := range v {
			// JSON keys are always strings.
			child := strings.TrimPrefix(path+"."+item.Key.(string), ".")
			if at, message := unusable(item.Value, child); message != "" {
				return at, message
			}
		}
	case []any:
		for i, item := range v {
			if at, message := unusable(item, fmt.Sprintf("%s[%d]", path, i)); message != "" {
				return at, message
			}
		}
	case string:
		if strings.HasPrefix(v, "ENC[") {
			return path, "a value is still encrypted"
		}
	case nil, bool, int, float64:
	default: // the type label of an encrypted value is not authenticated
		return path, "a value has a type that JSON does not have"
	}
	return "", ""
}
