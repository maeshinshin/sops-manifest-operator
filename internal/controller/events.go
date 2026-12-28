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
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// maxNote is the longest note the API server takes in an Event.
const maxNote = 1024

// report records an Event if the status or reason of Ready differs from before.
// Its text is the message of the condition, which holds no decrypted value.
func (r *SopsManifestReconciler) report(sm *sopsv1alpha1.SopsManifest, before *metav1.Condition) {
	after := meta.FindStatusCondition(sm.Status.Conditions, sopsv1alpha1.ConditionReady)
	if r.Recorder == nil || before != nil && before.Status == after.Status && before.Reason == after.Reason {
		return
	}
	eventType := corev1.EventTypeWarning
	if after.Status == metav1.ConditionTrue {
		eventType = corev1.EventTypeNormal
	}
	r.Recorder.Eventf(sm, nil, eventType, after.Reason, "Reconcile", "%s", eventNote(after.Message))
}

// eventNote cuts message to what fits in the note of an Event.
func eventNote(message string) string {
	return strings.ToValidUTF8(message[:min(len(message), maxNote)], "")
}
