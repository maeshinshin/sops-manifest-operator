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

package controller

import "testing"

func TestSafeField(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"spec.hostnames[0]", "spec.hostnames[0]"},
		{"data[tls.crt]", "data[tls.crt]"},
		{`.spec.ports[port=80,protocol="TCP"].name`, ".spec.ports"},
		{`.spec.hosts[name="a].example.com"].x`, ".spec.hosts"},
		{`.spec.finalizers["private.example.com"]`, ".spec.finalizers"},
		{`.spec.rules[0].matches[value="private.example.com"]`, ".spec.rules[0].matches"},
		{`"private.example.com"`, ""},
	} {
		if got := safeField(tt.in); got != tt.want {
			t.Errorf("safeField(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
