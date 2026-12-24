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
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
	"github.com/maeshinshin/sops-manifest-operator/internal/decryption"
)

// resyncPeriod is how long a change by someone else to a target may stay.
const resyncPeriod = 5 * time.Minute

// SopsManifestReconciler reconciles a SopsManifest object
type SopsManifestReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// Direct reads SopsManifests and Secrets and reads and writes targets, never
	// through a cache. SetupWithManager makes one if it is nil.
	Direct client.Client
}

// +kubebuilder:rbac:groups=sops.maeshin.dev,resources=sopsmanifests,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=sops.maeshin.dev,resources=sopsmanifests/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=sops.maeshin.dev,resources=sopsmanifests/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch

// Reconcile decrypts the manifest of a SopsManifest and applies it.
// The rights on the kinds it applies are granted by the chart, not here.
func (r *SopsManifestReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	sm := &sopsv1alpha1.SopsManifest{}
	if err := r.Direct.Get(ctx, req.NamespacedName, sm); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	stored := sm.Status.DeepCopy()
	generation := sm.Generation

	f := r.reconcile(ctx, sm, stored)
	setReady(sm, generation, f)
	if statusFailure := r.patchStatus(ctx, sm, stored); f == nil {
		f = statusFailure
	}
	if f != nil {
		// controller-runtime logs this: it holds the sentence of the operator only.
		return ctrl.Result{}, errors.New(f.message)
	}
	return ctrl.Result{RequeueAfter: resyncPeriod}, nil
}

func (r *SopsManifestReconciler) reconcile(ctx context.Context, sm *sopsv1alpha1.SopsManifest,
	stored *sopsv1alpha1.SopsManifestStatus) *failure {
	t, f := r.resolve(sm)
	if f != nil {
		return f
	}
	u, f := r.decrypt(ctx, sm, t.ref)
	if f != nil {
		return f
	}
	current := emptyObject(t.ref)
	switch err := r.Direct.Get(ctx, client.ObjectKeyFromObject(current), current); {
	case apierrors.IsNotFound(err):
		current = nil
	case err != nil:
		return apiFailure(err, t.resource, "reading")
	default:
		if f := r.checkOwner(ctx, sm, current); f != nil {
			return f
		}
	}
	// Recorded before the first apply, so that the object is never without a record.
	if sm.Status.Target == nil {
		sm.Status.Target = &t.ref
		if f := r.patchStatus(ctx, sm, stored); f != nil {
			return f
		}
	}
	if err := r.write(ctx, sm, u, current); err != nil {
		return apiFailure(err, t.resource, "applying")
	}
	sm.Status.Target = &t.ref
	return nil
}

func (r *SopsManifestReconciler) decrypt(ctx context.Context, sm *sopsv1alpha1.SopsManifest,
	ref sopsv1alpha1.TargetReference) (*unstructured.Unstructured, *failure) {
	keys, f := r.loadKeys(ctx, sm)
	if f != nil {
		return nil, f
	}
	plaintext, err := decryption.Decrypt(ctx, sm.Manifest.Raw, sm.Sops.Raw, keys)
	if err != nil {
		var e *decryption.Error
		reason := sopsv1alpha1.ReasonDecryptFailed
		if errors.As(err, &e) && e.Kind == decryption.KindKey {
			reason = sopsv1alpha1.ReasonKeyUnavailable
		} else if errors.As(err, &e) && e.Kind == decryption.KindManifest {
			reason = sopsv1alpha1.ReasonInvalidManifest
		}
		return nil, fail(reason, err.Error()) // a fixed sentence and a field path
	}
	return r.decode(sm, plaintext, ref)
}

func (r *SopsManifestReconciler) loadKeys(ctx context.Context,
	sm *sopsv1alpha1.SopsManifest) (decryption.Keys, *failure) {
	var keys decryption.Keys
	var f *failure
	read := func(selector *sopsv1alpha1.SecretKeySelector) []byte {
		if f != nil {
			return nil
		}
		name := types.NamespacedName{Namespace: sm.Namespace, Name: selector.Name}
		if selector.Namespace != nil {
			name.Namespace = *selector.Namespace
		}
		secret := &corev1.Secret{}
		if err := r.Direct.Get(ctx, name, secret); err != nil {
			f = fail(sopsv1alpha1.ReasonKeyUnavailable, "the key Secret "+name.String()+" cannot be read")
			return nil
		}
		if len(secret.Data[selector.Key]) == 0 {
			f = fail(sopsv1alpha1.ReasonKeyUnavailable,
				"the key Secret "+name.String()+" has nothing under "+selector.Key)
		}
		return secret.Data[selector.Key]
	}
	if age := sm.Spec.Decryption.Age; age != nil {
		keys.Age = read(&age.KeyRef)
	}
	if pgp := sm.Spec.Decryption.PGP; pgp != nil {
		keys.PGP = read(&pgp.KeyRef)
		if pgp.PassphraseRef != nil {
			keys.Passphrase = read(pgp.PassphraseRef)
		}
	}
	return keys, f
}

// SetupWithManager sets up the controller with the Manager.
func (r *SopsManifestReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Direct == nil {
		config := rest.CopyConfig(mgr.GetConfig())
		// A warning of the API server or of an admission policy may quote a decrypted value.
		config.WarningHandlerWithContext = rest.NoWarnings{}
		direct, err := client.New(config, client.Options{Scheme: mgr.GetScheme(), Mapper: mgr.GetRESTMapper()})
		if err != nil {
			return err
		}
		r.Direct = direct
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&sopsv1alpha1.SopsManifest{}).
		Named("sopsmanifest").
		Complete(r)
}
