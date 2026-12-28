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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	authzv1 "k8s.io/api/authorization/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

// SetupSopsManifestWebhookWithManager registers the webhook for SopsManifest in the manager.
func SetupSopsManifestWebhookWithManager(mgr ctrl.Manager,
	keyNamespaces []string) (*SopsManifestCustomValidator, error) {
	v := &SopsManifestCustomValidator{Client: mgr.GetClient(), Mapper: mgr.GetRESTMapper(),
		KeyNamespaces: keyNamespaces}
	return v, ctrl.NewWebhookManagedBy(mgr, &sopsv1alpha1.SopsManifest{}).WithValidator(v).Complete()
}

// +kubebuilder:rbac:groups=authorization.k8s.io,resources=subjectaccessreviews,verbs=create
// +kubebuilder:webhook:path=/validate-sops-maeshin-dev-v1alpha1-sopsmanifest,mutating=false,failurePolicy=fail,sideEffects=None,groups=sops.maeshin.dev,resources=sopsmanifests,verbs=create;update,versions=v1alpha1,name=vsopsmanifest-v1alpha1.kb.io,admissionReviewVersions=v1

// SopsManifestCustomValidator admits a SopsManifest only if its author could do by hand
// what the operator will do for it.
//
// +kubebuilder:object:generate=false
type SopsManifestCustomValidator struct {
	// Client creates the SubjectAccessReviews.
	Client client.Client
	Mapper meta.RESTMapper
	// KeyNamespaces are the namespaces key Secrets may be in. Empty means all.
	KeyNamespaces []string
}

// ValidateCreate checks the author's rights on the key Secrets and the target.
func (v *SopsManifestCustomValidator) ValidateCreate(ctx context.Context, obj *sopsv1alpha1.SopsManifest) (admission.Warnings, error) {
	if err := v.checkKeyNamespaces(obj); err != nil {
		return nil, err
	}
	return nil, v.authorize(ctx, nil, obj)
}

// ValidateUpdate checks like ValidateCreate, unless nothing the operator acts on changed:
// the operator itself updates finalizers and must not be stopped.
func (v *SopsManifestCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *sopsv1alpha1.SopsManifest) (admission.Warnings, error) {
	if equality.Semantic.DeepEqual(oldObj.Spec, newObj.Spec) &&
		sameJSON(oldObj.Manifest.Raw, newObj.Manifest.Raw) &&
		sameJSON(oldObj.Sops.Raw, newObj.Sops.Raw) {
		return nil, nil
	}
	// Only changed key references: a narrowed setting must not stop other writes, such as a
	// switch to Retain before a deletion. The controller reads no forbidden key anyway.
	if !equality.Semantic.DeepEqual(oldObj.Spec.Decryption, newObj.Spec.Decryption) {
		if err := v.checkKeyNamespaces(newObj); err != nil {
			return nil, err
		}
	}
	return nil, v.authorize(ctx, oldObj, newObj)
}

// ValidateDelete admits every deletion: the webhook is not registered for it.
func (v *SopsManifestCustomValidator) ValidateDelete(context.Context, *sopsv1alpha1.SopsManifest) (admission.Warnings, error) {
	return nil, nil
}

// checkKeyNamespaces refuses a key Secret outside the setting of the operator.
func (v *SopsManifestCustomValidator) checkKeyNamespaces(obj *sopsv1alpha1.SopsManifest) error {
	for _, ref := range obj.KeyRefs() {
		if refusal := sopsv1alpha1.RefusedKey(ref, v.KeyNamespaces); refusal != "" {
			return errors.New(refusal)
		}
	}
	return nil
}

// authorize reviews every right obj needs. oldObj is nil on create.
func (v *SopsManifestCustomValidator) authorize(ctx context.Context, oldObj, obj *sopsv1alpha1.SopsManifest) error {
	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return err
	}
	user := req.UserInfo
	extra := make(map[string]authzv1.ExtraValue, len(user.Extra))
	for k, values := range user.Extra {
		extra[k] = authzv1.ExtraValue(values)
	}
	need := func(verb string, r schema.GroupVersionResource, namespace, name string) error {
		review := &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{
			User: user.Username, UID: user.UID, Groups: user.Groups, Extra: extra,
			ResourceAttributes: &authzv1.ResourceAttributes{
				Verb: verb, Group: r.Group, Version: r.Version, Resource: r.Resource,
				Namespace: namespace, Name: name,
			},
		}}
		right := fmt.Sprintf("%s %s %q", verb, r.GroupResource(), name)
		if namespace != "" {
			right += fmt.Sprintf(" in namespace %q", namespace)
		}
		if err := v.Client.Create(ctx, review); err != nil {
			return fmt.Errorf("checking permission to %s: %w", right, err)
		}
		if !review.Status.Allowed {
			return errors.New("you need permission to " + right)
		}
		return nil
	}

	secrets := schema.GroupVersionResource{Version: "v1", Resource: "secrets"}
	for _, ref := range obj.KeyRefs() {
		if err := need("get", secrets, ref.Namespace, ref.Name); err != nil {
			return err
		}
	}

	target, err := obj.TargetReference()
	if err != nil {
		return err
	}
	unknown := fmt.Sprintf("apiVersion %q, kind %q", target.APIVersion, target.Kind)
	gv, err := schema.ParseGroupVersion(target.APIVersion)
	if err != nil {
		return fmt.Errorf("unknown kind: %s", unknown)
	}
	// The API server checks escalation on RBAC objects, and this webhook on a
	// SopsManifest, against whoever applies them: the operator, not the author.
	if gv.Group == rbacv1.GroupName || gv.Group == sopsv1alpha1.SchemeGroupVersion.Group {
		return fmt.Errorf("%s is not supported as a target", unknown)
	}
	mapping, err := v.Mapper.RESTMapping(schema.GroupKind{Group: gv.Group, Kind: target.Kind}, gv.Version)
	if meta.IsNoMatchError(err) {
		return fmt.Errorf("unknown kind: %s", unknown)
	}
	if err != nil {
		return fmt.Errorf("looking up %s: %w", unknown, err)
	}
	if mapping.Scope.Name() == meta.RESTScopeNameRoot {
		target.Namespace = ""
	}

	retain := obj.Spec.DeletionPolicy == sopsv1alpha1.DeletionPolicyRetain
	// The name is set on create too: server-side apply, which the operator uses,
	// is authorized that way, so resourceNames count as they do by hand.
	verbs := []string{"create", "patch"}
	if !retain {
		verbs = append(verbs, "delete")
	}
	for _, verb := range verbs {
		if err := need(verb, mapping.Resource, target.Namespace, target.Name); err != nil {
			return err
		}
	}

	// The operator deletes what status says it holds. Retain becoming Delete on the
	// same target is covered by the delete above.
	if oldObj == nil || retain {
		return nil
	}
	held := oldObj.Status.PreviousTargets
	if t := oldObj.Status.Target; t != nil {
		held = append([]sopsv1alpha1.TargetReference{*t}, held...)
	}
	for _, old := range held {
		if old == target {
			continue
		}
		oldGV, err := schema.ParseGroupVersion(old.APIVersion)
		if err != nil {
			return fmt.Errorf("status: %w", err)
		}
		// Any served version will do: rights do not depend on it.
		oldMapping, err := v.Mapper.RESTMapping(schema.GroupKind{Group: oldGV.Group, Kind: old.Kind})
		if meta.IsNoMatchError(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("looking up apiVersion %q, kind %q: %w", old.APIVersion, old.Kind, err)
		}
		if err := need("delete", oldMapping.Resource, old.Namespace, old.Name); err != nil {
			return err
		}
	}
	return nil
}

// sameJSON reports whether a and b are the same JSON value. Numbers are compared
// as written, so that large integers do not collapse into one float.
func sameJSON(a, b []byte) bool {
	decode := func(raw []byte) (out any, err error) {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		return out, d.Decode(&out)
	}
	x, errX := decode(a)
	y, errY := decode(b)
	return errX == nil && errY == nil && reflect.DeepEqual(x, y)
}
