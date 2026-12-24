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
	"encoding/json"
	"os"
	"testing"
)

func TestFixtureWrittenByTheSopsCLI(t *testing.T) {
	file, err := os.ReadFile("testdata/httproute.sops.json")
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile("testdata/age.key")
	if err != nil {
		t.Fatal(err)
	}
	var e encrypted
	if err := json.Unmarshal(file, &e); err != nil {
		t.Fatal(err)
	}
	got, err := decrypt(e, Keys{Age: key})
	assertPlain(t, got, err, `{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute",`+
		`"metadata":{"name":"web"},"spec":{"hostnames":["web.example.com"],`+
		`"rules":[{"backendRefs":[{"name":"web","port":80}]}]}}`)
}
