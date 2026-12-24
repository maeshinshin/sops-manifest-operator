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
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

// maxCauses keeps the condition message short.
const maxCauses = 10

var sopsManifests = sopsv1alpha1.SchemeGroupVersion.WithResource("sopsmanifests").GroupResource()

// failure is why a SopsManifest is not Ready. Its message is built by the
// operator: it goes to status and, through the returned error, to the log.
type failure struct {
	reason  string
	message string
}

func fail(reason, message string) *failure {
	return &failure{reason: reason, message: message}
}

// apiFailure reduces an error of the API server to its machine reason and the
// fields it names. Its message may quote decrypted values and is dropped.
func apiFailure(err error, gr schema.GroupResource, doing string) *failure {
	if apierrors.IsForbidden(err) {
		return fail(sopsv1alpha1.ReasonNotPermitted, fmt.Sprintf(
			"%s %s is forbidden: the RBAC of the operator does not allow it, or an admission policy refused it",
			doing, gr))
	}
	message := fmt.Sprintf("%s %s failed", doing, gr)
	var status apierrors.APIStatus
	if !errors.As(err, &status) {
		return fail(sopsv1alpha1.ReasonApplyFailed, message+": the API server could not be reached or gave no reason")
	}
	s := status.Status()
	// An admission webhook chooses the reason and causes of its answer, which may
	// hold values. This prefix is the API server's own.
	if strings.HasPrefix(s.Message, `admission webhook "`) {
		return fail(sopsv1alpha1.ReasonApplyFailed, message+": an admission webhook refused it")
	}
	if s.Reason != metav1.StatusReasonUnknown {
		message += ": " + string(s.Reason)
	}
	if s.Details != nil {
		var fields []string
		for _, cause := range s.Details.Causes {
			if field := safeField(cause.Field); field != "" {
				fields = append(fields, field)
			}
		}
		// The API server lists causes in random order: the message must not follow it.
		slices.Sort(fields)
		fields = slices.Compact(fields)
		if len(fields) > 0 {
			message += " at " + strings.Join(fields[:min(len(fields), maxCauses)], ", ")
		}
	}
	return fail(sopsv1alpha1.ReasonApplyFailed, message)
}

// safeField cuts a path before a selector that holds a value, like ports[protocol="TCP"].
func safeField(path string) string {
	if i := strings.IndexAny(path, `="`); i >= 0 {
		return path[:max(strings.LastIndex(path[:i], "["), 0)]
	}
	return path
}

// setReady records the outcome of a reconcile of the given generation.
func setReady(sm *sopsv1alpha1.SopsManifest, generation int64, f *failure) {
	condition := metav1.Condition{
		Type:               sopsv1alpha1.ConditionReady,
		Status:             metav1.ConditionTrue,
		Reason:             sopsv1alpha1.ReasonApplied,
		Message:            "the manifest is applied",
		ObservedGeneration: generation,
	}
	if f != nil {
		condition.Status, condition.Reason, condition.Message = metav1.ConditionFalse, f.reason, f.message
	}
	meta.SetStatusCondition(&sm.Status.Conditions, condition)
	sm.Status.ObservedGeneration = generation
}

// patchStatus writes sm.Status if it differs from stored, which it then updates.
// sm itself is left as it was read: what is applied must not change half way.
func (r *SopsManifestReconciler) patchStatus(ctx context.Context, sm *sopsv1alpha1.SopsManifest,
	stored *sopsv1alpha1.SopsManifestStatus) *failure {
	if equality.Semantic.DeepEqual(&sm.Status, stored) {
		return nil
	}
	base := sm.DeepCopy()
	base.Status = *stored
	patched := sm.DeepCopy()
	if err := r.Status().Patch(ctx, patched, client.MergeFrom(base)); client.IgnoreNotFound(err) != nil {
		return apiFailure(err, sopsManifests, "writing the status of")
	}
	*stored = *sm.Status.DeepCopy()
	sm.ResourceVersion = patched.ResourceVersion
	return nil
}
