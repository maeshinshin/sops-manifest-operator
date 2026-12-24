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
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
)

// edit applies f to a decoded copy of the encrypted manifest.
func edit(t *testing.T, e encrypted, f func(spec, root map[string]any)) encrypted {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(e.Manifest, &m); err != nil {
		t.Fatal(err)
	}
	f(m["spec"].(map[string]any), m)
	var err error
	if e.Manifest, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestTampering(t *testing.T) {
	id := newAge(t)
	e := seal(t, plain, ageGroup(t, id.Recipient().String()))
	two := seal(t, plain, ageGroup(t, id.Recipient().String()), ageGroup(t, newAge(t).Recipient().String()))
	user := func(m map[string]any) string { return m["stringData"].(map[string]any)["user"].(string) }
	retype := func(m map[string]any, to string) {
		s := m["stringData"].(map[string]any)
		s["user"] = strings.Replace(s["user"].(string), "type:str", "type:"+to, 1)
	}

	tests := []struct {
		name string
		in   encrypted
		kind Kind
		path string
	}{
		{"value moved to another field", edit(t, e, func(spec, m map[string]any) {
			spec["hostnames"].([]any)[0] = user(m)
		}), KindDecrypt, ""},
		{"value edited", edit(t, e, func(_, m map[string]any) {
			s := m["stringData"].(map[string]any)
			s["user"] = regexp.MustCompile(`data:(.)`).ReplaceAllStringFunc(user(m), func(v string) string {
				if v == "data:A" {
					return "data:B"
				}
				return "data:A"
			})
		}), KindDecrypt, ""},
		{"plaintext in an encrypted field", edit(t, e, func(spec, _ map[string]any) {
			spec["hostnames"].([]any)[1] = "plain.example.com"
		}), KindDecrypt, ""},
		{"ENC[ left in the result", edit(t, e, func(spec, m map[string]any) {
			spec["other"] = []any{map[string]any{"name": user(m)}}
		}), KindManifest, "spec.other[0].name"},
		{"type label changed to bytes", edit(t, e, func(_, m map[string]any) { retype(m, "bytes") }),
			KindDecrypt, ""},
		{"type label changed to comment", edit(t, e, func(_, m map[string]any) { retype(m, "comment") }),
			KindManifest, "stringData.user"},
		{"more than one key group", two, KindDecrypt, ""},
		{"manifest is not an object", encrypted{Manifest: []byte(`"text"`), Sops: e.Sops}, KindManifest, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decrypt(tt.in, Keys{Age: []byte(id.String())})
			if e := assertKind(t, got, err, tt.kind); e.Path != tt.path {
				t.Fatalf("path %q, want %q", e.Path, tt.path)
			}
		})
	}
}

func TestEncryptedHostnameOutsideTheRegexNamesTheField(t *testing.T) {
	id := newAge(t)
	e := seal(t, plain, ageGroup(t, id.Recipient().String()))
	var meta map[string]any
	if err := json.Unmarshal(e.Sops, &meta); err != nil {
		t.Fatal(err)
	}
	meta["encrypted_regex"] = "^(data|stringData)$"
	e.Sops, _ = json.Marshal(meta)
	got, err := decrypt(e, Keys{Age: []byte(id.String())})
	if path := assertKind(t, got, err, KindManifest).Path; path != "spec.hostnames[0]" {
		t.Fatalf("path %q", path)
	}
}

func TestMalformedInput(t *testing.T) {
	id := newAge(t)
	e := seal(t, plain, ageGroup(t, id.Recipient().String()))
	with := func(key string, value any) string {
		var meta map[string]any
		if err := json.Unmarshal(e.Sops, &meta); err != nil {
			t.Fatal(err)
		}
		if value == "delete" {
			delete(meta, key)
		} else {
			meta[key] = value
		}
		out, _ := json.Marshal(meta)
		return string(out)
	}

	metas := []string{
		``, `null`, `[]`, `{}`, `"x"`, `1`, `true`, `{`, `{}}`,
		with("lastmodified", "delete"), with("lastmodified", 3), with("lastmodified", nil),
		with("age", nil), with("age", "x"), with("age", []any{}), with("age", []any{nil}), with("age", []any{"x"}),
		with("age", []any{map[string]any{"recipient": 1, "enc": []any{}}}),
		with("age", []any{map[string]any{"recipient": "x", "enc": "x"}}),
		with("age", "delete"), with("key_groups", []any{nil}), with("shamir_threshold", "x"),
		with("encrypted_regex", "("), with("encrypted_regex", 1), with("encrypted_suffix", "x"),
		with("pgp", []any{map[string]any{}}), with("kms", []any{nil}), with("hckms", []any{map[string]any{}}),
		with("azure_kv", "x"), with("hc_vault", []any{1}), with("gcp_kms", map[string]any{}),
		with("version", map[string]any{}), with("unknown", []any{[]any{}}),
	}
	manifests := []string{
		``, `null`, `[]`, `"x"`, `{`, `{"a":1e400}`, `{"spec":{"hostnames":"E"}}`,
		`{"spec":{"hostnames":[1]}}`, `{"data":{"a":"x"}}`, `{"data":{"a":"ENC[AES256_GCM,data:x,iv:x,tag:x,type:str]"}}`,
		"{\"data\":{\"a\":\"ENC[AES256_GCM,data:eA==,iv:\\r,tag:eA==,type:str]\"}}",
	}
	check := func(manifest, meta string) {
		t.Helper()
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("panic on manifest %q, sops %q: %v", manifest, meta, r)
			}
		}()
		got, err := Decrypt(context.Background(), []byte(manifest), []byte(meta), Keys{Age: []byte(id.String())})
		if err != nil {
			var de *Error
			if !errors.As(err, &de) || got != nil {
				t.Errorf("manifest %q, sops %q: %v, %q", manifest, meta, err, got)
				return
			}
			assertNoSecretText(t, de)
		}
	}
	for _, meta := range metas {
		check(string(e.Manifest), meta)
	}
	for _, manifest := range manifests {
		check(manifest, string(e.Sops))
	}
	// mac is never read, so a file without one still decrypts.
	for _, meta := range []string{with("mac", "delete"), with("mac", "x")} {
		got, err := Decrypt(context.Background(), e.Manifest, []byte(meta), Keys{Age: []byte(id.String())})
		assertPlain(t, got, err, plain)
	}
}

func TestCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := Decrypt(ctx, []byte(`{}`), []byte(`{}`), Keys{})
	_ = assertKind(t, got, err, KindDecrypt)
}
