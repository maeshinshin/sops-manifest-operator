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
	"encoding/json"
	"slices"

	corev1 "k8s.io/api/core/v1"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/util/csaupgrade"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

const (
	argoTrackingAnnotation = "argocd.argoproj.io/tracking-id"
	// kubectlApplier is the field manager of kubectl apply --server-side.
	kubectlApplier = "kubectl"
)

// managedElsewhere says what manages u besides a SopsManifest, "" if nothing does.
func managedElsewhere(u *unstructured.Unstructured) string {
	if metav1.GetControllerOf(u) != nil {
		return "another object controls it"
	}
	if _, tracked := u.GetAnnotations()[argoTrackingAnnotation]; tracked {
		return "Argo CD manages it"
	}
	return ""
}

// checkOwner says whether sm may write the existing object u.
func (r *SopsManifestReconciler) checkOwner(ctx context.Context, sm *sopsv1alpha1.SopsManifest,
	u *unstructured.Unstructured) *failure {
	conflict := func(message string) *failure {
		return fail(sopsv1alpha1.ReasonConflict, "the object exists and "+message)
	}
	if other := managedElsewhere(u); other != "" {
		return conflict(other)
	}
	uid := types.UID(u.GetLabels()[ownerLabel])
	if uid == sm.UID {
		return nil
	}
	if uid != "" {
		others := &sopsv1alpha1.SopsManifestList{}
		if err := r.Direct.List(ctx, others); err != nil {
			return apiFailure(err, sopsManifests, "listing")
		}
		if slices.ContainsFunc(others.Items, func(o sopsv1alpha1.SopsManifest) bool { return o.UID == uid }) {
			return conflict("another SopsManifest owns it")
		}
	}
	if !sm.Spec.Adopt {
		return conflict("spec.adopt is not set")
	}
	return nil
}

// takeOver hands the fields that kubectl owns on u to the operator, so that one
// which the manifest does not have goes away with the next apply. The patch
// carries the resourceVersion of u and leaves u as the server has it then.
func (r *SopsManifestReconciler) takeOver(ctx context.Context, u *unstructured.Unstructured) error {
	entries := u.GetManagedFields()
	for i := range entries {
		// csaupgrade reads Update entries only.
		if entries[i].Manager == kubectlApplier && entries[i].Operation == metav1.ManagedFieldsOperationApply &&
			entries[i].Subresource == "" {
			entries[i].Operation = metav1.ManagedFieldsOperationUpdate
		}
	}
	u.SetManagedFields(entries)
	kubectl := sets.New(kubectlApplier, "kubectl-client-side-apply", "kubectl-create", "kubectl-edit")
	if err := csaupgrade.UpgradeManagedFields(u, kubectl, fieldOwner); err != nil {
		return err
	}
	var ops []map[string]any
	if _, found := u.GetAnnotations()[corev1.LastAppliedConfigAnnotation]; found {
		ops = append(ops, patchOp("remove",
			"/metadata/annotations/kubectl.kubernetes.io~1last-applied-configuration", nil))
	}
	return r.patchManagedFields(ctx, u, u.GetManagedFields(), ops...)
}

// dropCreateEntry removes the entry that the create of a target left. It would
// keep a field that left the manifest.
func (r *SopsManifestReconciler) dropCreateEntry(ctx context.Context, u *unstructured.Unstructured) error {
	entries := u.GetManagedFields()
	kept := slices.DeleteFunc(slices.Clone(entries), func(e metav1.ManagedFieldsEntry) bool {
		return e.Manager == fieldOwner && e.Operation == metav1.ManagedFieldsOperationUpdate && e.Subresource == ""
	})
	// The server ignores an empty list, so there has to be an entry that stays.
	if len(kept) == len(entries) || len(kept) == 0 {
		return nil
	}
	return r.patchManagedFields(ctx, u, kept)
}

func (r *SopsManifestReconciler) patchManagedFields(ctx context.Context, u *unstructured.Unstructured,
	entries []metav1.ManagedFieldsEntry, ops ...map[string]any) error {
	if len(entries) > 0 {
		ops = append(ops, patchOp("replace", "/metadata/managedFields", entries))
	}
	if len(ops) == 0 {
		return nil
	}
	// A changed resourceVersion makes the server answer with a conflict.
	ops = append(ops, patchOp("replace", "/metadata/resourceVersion", u.GetResourceVersion()))
	patch, err := json.Marshal(ops)
	if err != nil {
		return err
	}
	return r.Direct.Patch(ctx, u, client.RawPatch(types.JSONPatchType, patch))
}

// patchOp is one operation of a JSON patch.
func patchOp(op, path string, value any) map[string]any {
	return map[string]any{"op": op, "path": path, "value": value}
}
