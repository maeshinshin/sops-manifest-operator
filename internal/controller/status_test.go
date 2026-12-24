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

import (
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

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

func TestAPIFailureFields(t *testing.T) {
	message := func(fields ...string) string {
		causes := make([]metav1.StatusCause, len(fields))
		for i, f := range fields {
			causes[i] = metav1.StatusCause{Field: f}
		}
		return apiFailure(&apierrors.StatusError{ErrStatus: metav1.Status{
			Reason:  metav1.StatusReasonInvalid,
			Details: &metav1.StatusDetails{Causes: causes},
		}}, sopsManifests, "applying").message
	}
	const want = "applying sopsmanifests.sops.maeshin.dev failed: Invalid at a, b, c, d, e, f, g, h, i, j"
	for _, got := range []string{
		message("k", "j", "i", "h", "g", "f", "e", "d", "c", "b", "a"),
		message("a", "a", "b", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"),
	} {
		if got != want {
			t.Errorf("message = %q, want %q", got, want)
		}
	}
}

// An admission webhook writes the reason and the causes of its answer itself.
func TestAPIFailureFromAdmissionWebhook(t *testing.T) {
	const marker = "private.example.com"
	err := &apierrors.StatusError{ErrStatus: metav1.Status{
		// The prefix is the one the API server puts in front.
		Message: `admission webhook "policy.example.com" denied the request: ` + marker,
		Reason:  marker,
		Details: &metav1.StatusDetails{Causes: []metav1.StatusCause{{Field: marker}}},
	}}
	const want = "applying sopsmanifests.sops.maeshin.dev failed: an admission webhook refused it"
	if got := apiFailure(err, sopsManifests, "applying").message; got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
}
