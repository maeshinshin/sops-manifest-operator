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

package v1alpha1

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

const testNamespace = "apps"

func TestTargetReference(t *testing.T) {
	tests := []struct{ name, manifest, err string }{
		{"no namespace", `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"a"}}`, ""},
		{"same namespace", `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"a","namespace":"apps"}}`, ""},
		{"other namespace", `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"a","namespace":"kube-system"}}`,
			"manifest.metadata.namespace must be empty or the namespace of the SopsManifest"},
		{"encrypted namespace", `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"a","namespace":"ENC[x]"}}`,
			"manifest.metadata.namespace must be empty or the namespace of the SopsManifest"},
		{"no apiVersion", `{"kind":"Secret","metadata":{"name":"a"}}`, "manifest.apiVersion is required"},
		{"encrypted kind", `{"apiVersion":"v1","kind":"ENC[x]","metadata":{"name":"a"}}`, "manifest.kind must not be encrypted"},
		{"generateName only", `{"apiVersion":"v1","kind":"Secret","metadata":{"generateName":"a"}}`, "manifest.metadata.name is required"},
		{"kind in other letter case", `{"apiVersion":"v1","Kind":"Secret","metadata":{"name":"a"}}`, "manifest.kind is required"},
		{"a second kind in other letter case is ignored",
			`{"apiVersion":"v1","kind":"Secret","KIND":"Role","\u212aind":"Role","metadata":{"name":"a","Namespace":"kube-system"}}`, ""},
		{"name is a number", `{"apiVersion":"v1","kind":"Secret","metadata":{"name":1}}`,
			"manifest: apiVersion, kind, metadata.name and metadata.namespace must be strings"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := SopsManifest{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace}, Manifest: runtime.RawExtension{Raw: []byte(tt.manifest)}}
			got, err := m.TargetReference()
			if tt.err != "" {
				if err == nil || err.Error() != tt.err {
					t.Fatalf("got error %v, want %q", err, tt.err)
				}
				return
			}
			want := TargetReference{APIVersion: "v1", Kind: "Secret", Namespace: testNamespace, Name: "a"}
			if err != nil || got != want {
				t.Fatalf("got %+v, %v, want %+v", got, err, want)
			}
		})
	}
}

func TestKeyRefs(t *testing.T) {
	other := "keys"
	m := SopsManifest{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace}}
	m.Spec.Decryption.PGP = &PGPSource{
		KeyRef:        SecretKeySelector{Name: "pgp", Namespace: &other, Key: "key"},
		PassphraseRef: &SecretKeySelector{Name: "pass", Key: "key"},
	}
	refs := m.KeyRefs()
	if len(refs) != 2 || refs[0].String() != "keys/pgp" || refs[1].String() != "apps/pass" {
		t.Fatalf("got %v", refs)
	}
}
