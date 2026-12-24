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
	"encoding/base64"
	"slices"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

const (
	fieldOwner      = "sops-manifest-operator"
	ownerLabel      = "sops.maeshin.dev/owner-uid"
	targetFinalizer = "sops.maeshin.dev/target"
)

// target is where the manifest goes.
type target struct {
	ref      sopsv1alpha1.TargetReference
	resource schema.GroupResource
}

// resolve reads the identity of the target and asks the API server for its scope.
func (r *SopsManifestReconciler) resolve(sm *sopsv1alpha1.SopsManifest) (target, *failure) {
	ref, err := sm.TargetReference()
	if err != nil {
		return target{}, fail(sopsv1alpha1.ReasonInvalidManifest, err.Error()) // a fixed sentence
	}
	gvk := schema.FromAPIVersionAndKind(ref.APIVersion, ref.Kind)
	mapping, err := r.Direct.RESTMapper().RESTMapping(gvk.GroupKind(), gvk.Version)
	if meta.IsNoMatchError(err) {
		return target{}, fail(sopsv1alpha1.ReasonApplyFailed, "the API server does not serve the kind of the manifest")
	}
	if err != nil {
		return target{}, fail(sopsv1alpha1.ReasonApplyFailed, "the kind of the manifest cannot be looked up")
	}
	if mapping.Scope.Name() == meta.RESTScopeNameRoot {
		ref.Namespace = ""
	}
	return target{ref: ref, resource: mapping.Resource.GroupResource()}, nil
}

// emptyObject is a request for the object ref names.
func emptyObject(ref sopsv1alpha1.TargetReference) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion(ref.APIVersion)
	u.SetKind(ref.Kind)
	u.SetNamespace(ref.Namespace)
	u.SetName(ref.Name)
	return u
}

// decode turns the plaintext into the object to apply.
func (r *SopsManifestReconciler) decode(sm *sopsv1alpha1.SopsManifest, plaintext []byte,
	ref sopsv1alpha1.TargetReference) (*unstructured.Unstructured, *failure) {
	invalid := func(message string) (*unstructured.Unstructured, *failure) {
		return nil, fail(sopsv1alpha1.ReasonInvalidManifest, message)
	}
	u := &unstructured.Unstructured{}
	if err := u.UnmarshalJSON(plaintext); err != nil {
		return invalid("the manifest is not a Kubernetes object")
	}
	// The identity the author was checked against is the one that is applied.
	u.SetAPIVersion(ref.APIVersion)
	u.SetKind(ref.Kind)
	u.SetName(ref.Name)
	u.SetNamespace(ref.Namespace)
	u.SetResourceVersion("")
	// The API server merges stringData into data, so a key that left it would stay.
	if ref.APIVersion == "v1" && ref.Kind == "Secret" && !foldStringData(u) {
		return invalid("manifest.data and manifest.stringData must be maps, of strings for stringData")
	}
	if err := unstructured.SetNestedField(u.Object, string(sm.UID), "metadata", "labels", ownerLabel); err != nil {
		return invalid("manifest.metadata.labels must be a map")
	}
	if ref.Namespace != "" && sm.Spec.DeletionPolicy != sopsv1alpha1.DeletionPolicyRetain {
		if err := controllerutil.SetControllerReference(sm, u, r.Scheme); err != nil {
			return invalid("manifest.metadata.ownerReferences must not name a controller")
		}
	}
	return u, nil
}

func foldStringData(u *unstructured.Unstructured) bool {
	stringData, found, err := unstructured.NestedStringMap(u.Object, "stringData")
	if err != nil {
		return false
	}
	if !found {
		unstructured.RemoveNestedField(u.Object, "stringData")
		return true
	}
	for k, v := range stringData {
		if err := unstructured.SetNestedField(u.Object, base64.StdEncoding.EncodeToString([]byte(v)), "data", k); err != nil {
			return false
		}
	}
	unstructured.RemoveNestedField(u.Object, "stringData")
	return true
}

// write makes the target what u says. current is the object that was checked,
// nil if there was none. Nothing that happened to it since is overwritten: a new
// object is created, and every later write carries the resourceVersion of the one before.
func (r *SopsManifestReconciler) write(ctx context.Context, sm *sopsv1alpha1.SopsManifest,
	u, current *unstructured.Unstructured) error {
	switch {
	case current == nil:
		created := u.DeepCopy()
		if err := r.Direct.Create(ctx, created, client.FieldOwner(fieldOwner),
			client.FieldValidation(metav1.FieldValidationStrict)); err != nil {
			return err
		}
		current = created
	case current.GetLabels()[ownerLabel] != string(sm.UID):
		if err := r.takeOver(ctx, current); err != nil {
			return err
		}
	}
	u.SetResourceVersion(current.GetResourceVersion())
	if err := r.Direct.Apply(ctx, client.ApplyConfigurationFromUnstructured(u),
		client.FieldOwner(fieldOwner), client.ForceOwnership); err != nil {
		return err
	}
	// u now holds the answer of the server.
	return r.dropCreateEntry(ctx, u)
}

// release lets go of an object that is no longer the target: it deletes it, or
// with Retain takes the label and ownerReference off. Only an object that still
// carries the UID of sm is touched, and never the one with the UID applied,
// which is the same object under another apiVersion.
func (r *SopsManifestReconciler) release(ctx context.Context, sm *sopsv1alpha1.SopsManifest,
	ref sopsv1alpha1.TargetReference, applied types.UID) error {
	u := emptyObject(ref)
	if err := r.Direct.Get(ctx, client.ObjectKeyFromObject(u), u); err != nil {
		return ignoreGone(err)
	}
	if u.GetUID() == applied || u.GetLabels()[ownerLabel] != string(sm.UID) {
		return nil
	}
	if sm.Spec.DeletionPolicy == sopsv1alpha1.DeletionPolicyRetain {
		return ignoreGone(r.disown(ctx, sm, u, true))
	}
	uid, version := u.GetUID(), u.GetResourceVersion()
	return ignoreGone(r.Direct.Delete(ctx, u, client.Preconditions{UID: &uid, ResourceVersion: &version}))
}

// disown takes the ownerReference of sm, and with dropLabel its label, off u.
func (r *SopsManifestReconciler) disown(ctx context.Context, sm *sopsv1alpha1.SopsManifest,
	u *unstructured.Unstructured, dropLabel bool) error {
	before := u.DeepCopy()
	u.SetOwnerReferences(slices.DeleteFunc(u.GetOwnerReferences(),
		func(o metav1.OwnerReference) bool { return o.UID == sm.UID }))
	if dropLabel {
		unstructured.RemoveNestedField(u.Object, "metadata", "labels", ownerLabel)
	}
	if equality.Semantic.DeepEqual(before, u) {
		return nil
	}
	return r.Direct.Patch(ctx, u, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
}

// ignoreGone drops the errors that say the object, or its whole kind, is not there.
func ignoreGone(err error) error {
	if meta.IsNoMatchError(err) {
		return nil
	}
	return client.IgnoreNotFound(err)
}

// resourceOf names the resource of ref in a message.
func (r *SopsManifestReconciler) resourceOf(ref sopsv1alpha1.TargetReference) schema.GroupResource {
	gvk := schema.FromAPIVersionAndKind(ref.APIVersion, ref.Kind)
	mapping, err := r.Direct.RESTMapper().RESTMapping(gvk.GroupKind(), gvk.Version)
	if err != nil {
		return schema.GroupResource{Group: gvk.Group, Resource: gvk.Kind}
	}
	return mapping.Resource.GroupResource()
}
