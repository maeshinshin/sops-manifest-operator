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
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
	"github.com/maeshinshin/sops-manifest-operator/internal/decryption"
)

// keyRefIndex finds the SopsManifests that read a Secret.
const keyRefIndex = "keyRefs"

// resyncPeriod is how long a change by someone else to a target may stay.
const resyncPeriod = 5 * time.Minute

// SopsManifestReconciler reconciles a SopsManifest object
type SopsManifestReconciler struct {
	client.Client
	// Direct reads SopsManifests and Secrets and reads and writes targets, never
	// through a cache. SetupWithManager makes one if it is nil.
	Direct client.Client
	// KeyNamespaces are the namespaces key Secrets may be read from. Empty means all.
	KeyNamespaces []string
	// Recorder reports changes of the Ready condition. SetupWithManager makes one if it is nil.
	Recorder events.EventRecorder

	rateLimiter workqueue.TypedRateLimiter[reconcile.Request] // set by SetupWithManager if nil; tests slow it down
}

// +kubebuilder:rbac:groups=sops.maeshin.dev,resources=sopsmanifests,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=sops.maeshin.dev,resources=sopsmanifests/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=sops.maeshin.dev,resources=sopsmanifests/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch

// Reconcile decrypts the manifest of a SopsManifest and applies it.
// The rights on the kinds it applies are granted by the chart, not here.
func (r *SopsManifestReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	sm := &sopsv1alpha1.SopsManifest{}
	if err := r.Direct.Get(ctx, req.NamespacedName, sm); apierrors.IsNotFound(err) {
		return ctrl.Result{}, nil
	} else if err != nil {
		return ctrl.Result{}, errors.New(apiFailure(err, sopsManifests, "reading").message)
	}
	stored := sm.Status.DeepCopy()
	before := meta.FindStatusCondition(stored.Conditions, sopsv1alpha1.ConditionReady)
	generation := sm.Generation

	var f *failure
	if sm.DeletionTimestamp.IsZero() {
		f = r.reconcile(ctx, sm, stored)
	} else if f = r.finalize(ctx, sm); f == nil {
		return ctrl.Result{}, nil
	}
	setReady(sm, generation, f)
	// Reported once it is stored, so that a failed write does not repeat the Event.
	if statusFailure := r.patchStatus(ctx, sm, stored); statusFailure == nil {
		r.report(sm, before)
	} else if f == nil {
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
	// Settled before anything that can fail: a SopsManifest without its key must
	// still delete its target, or with Retain leave it.
	if f := r.setFinalizer(ctx, sm, sm.Spec.DeletionPolicy != sopsv1alpha1.DeletionPolicyRetain); f != nil {
		return f
	}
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
	// Recorded before the apply, so that no object is ever without a record.
	if old := sm.Status.Target; old == nil || *old != t.ref {
		if old != nil && !slices.Contains(sm.Status.PreviousTargets, *old) {
			sm.Status.PreviousTargets = append(sm.Status.PreviousTargets, *old)
		}
		sm.Status.PreviousTargets = slices.DeleteFunc(sm.Status.PreviousTargets,
			func(ref sopsv1alpha1.TargetReference) bool { return ref == t.ref })
		sm.Status.Target = &t.ref
		if f := r.patchStatus(ctx, sm, stored); f != nil {
			return f
		}
	}
	if err := r.write(ctx, sm, u, current); err != nil {
		return apiFailure(err, t.resource, "applying")
	}
	// Old targets go only now that the current one is in place.
	return r.releasePrevious(ctx, sm, u.GetUID(), "releasing")
}

// releasePrevious releases status.previousTargets and keeps those it could not.
func (r *SopsManifestReconciler) releasePrevious(ctx context.Context, sm *sopsv1alpha1.SopsManifest,
	applied types.UID, doing string) *failure {
	var f *failure
	sm.Status.PreviousTargets = slices.DeleteFunc(sm.Status.PreviousTargets,
		func(ref sopsv1alpha1.TargetReference) bool {
			err := r.release(ctx, sm, ref, applied)
			if err != nil && f == nil {
				f = apiFailure(err, r.resourceOf(ref), doing)
			}
			return err == nil
		})
	return f
}

// finalize removes the target of a SopsManifest that is being deleted. It does
// not decrypt: the identity of a target is in plaintext.
func (r *SopsManifestReconciler) finalize(ctx context.Context, sm *sopsv1alpha1.SopsManifest) *failure {
	if !controllerutil.ContainsFinalizer(sm, targetFinalizer) {
		return nil
	}
	if sm.Spec.DeletionPolicy != sopsv1alpha1.DeletionPolicyRetain {
		recorded := sm.Status.Target
		if recorded != nil {
			if err := r.release(ctx, sm, *recorded, ""); err != nil {
				return apiFailure(err, r.resourceOf(*recorded), "deleting")
			}
		}
		if f := r.releasePrevious(ctx, sm, "", "deleting"); f != nil {
			return f
		}
		// The manifest may name an object that is not recorded yet.
		// Forbidden means the operator could not have applied it.
		if t, f := r.resolve(sm); f == nil && (recorded == nil || *recorded != t.ref) {
			if err := r.release(ctx, sm, t.ref, ""); err != nil && !apierrors.IsForbidden(err) {
				return apiFailure(err, t.resource, "deleting")
			}
		}
	}
	return r.setFinalizer(ctx, sm, false)
}

func (r *SopsManifestReconciler) setFinalizer(ctx context.Context, sm *sopsv1alpha1.SopsManifest,
	want bool) *failure {
	if controllerutil.ContainsFinalizer(sm, targetFinalizer) == want {
		return nil
	}
	changed := sm.DeepCopy()
	if want {
		controllerutil.AddFinalizer(changed, targetFinalizer)
	} else {
		controllerutil.RemoveFinalizer(changed, targetFinalizer)
	}
	err := r.Patch(ctx, changed, client.MergeFromWithOptions(sm, client.MergeFromWithOptimisticLock{}))
	if client.IgnoreNotFound(err) != nil {
		return apiFailure(err, sopsManifests, "updating the finalizer of")
	}
	sm.Finalizers, sm.ResourceVersion = changed.Finalizers, changed.ResourceVersion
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
		if refusal := sopsv1alpha1.RefusedKey(name, r.KeyNamespaces); refusal != "" {
			f = fail(sopsv1alpha1.ReasonKeyUnavailable, refusal)
			return nil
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

// CacheByObject is the cache setting the controller needs from its manager. The
// annotations of a Secret may repeat its data, as the one of kubectl apply does.
// With keyNamespaces, only their Secrets are watched.
func CacheByObject(keyNamespaces []string) map[client.Object]cache.ByObject {
	secrets := cache.ByObject{Transform: func(obj any) (any, error) {
		if m, err := meta.Accessor(obj); err == nil {
			m.SetAnnotations(nil)
			m.SetManagedFields(nil)
		}
		return obj, nil
	}}
	// An empty map would not mean the same as nil, which follows the default.
	if len(keyNamespaces) > 0 {
		secrets.Namespaces = map[string]cache.Config{}
		for _, namespace := range keyNamespaces {
			secrets.Namespaces[namespace] = cache.Config{}
		}
	}
	// The one setting for Secrets also covers the metadata-only informer.
	return map[client.Object]cache.ByObject{&corev1.Secret{}: secrets}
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
	err := mgr.GetFieldIndexer().IndexField(context.Background(), &sopsv1alpha1.SopsManifest{}, keyRefIndex,
		func(o client.Object) []string {
			refs := o.(*sopsv1alpha1.SopsManifest).KeyRefs()
			names := make([]string, len(refs))
			for i, ref := range refs {
				names[i] = ref.String()
			}
			return names
		})
	if err != nil {
		return err
	}
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorder("sops-manifest-operator")
	}
	if r.rateLimiter == nil {
		// The default waits up to 1000 seconds: a failure must not outlast a resync.
		r.rateLimiter = workqueue.NewTypedItemExponentialFailureRateLimiter[reconcile.Request](
			5*time.Millisecond, resyncPeriod)
	}
	return ctrl.NewControllerManagedBy(mgr).
		// Without this a changed status message would undo the back-off. manifest,
		// sops and a deletion raise the generation too.
		For(&sopsv1alpha1.SopsManifest{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Named("sopsmanifest").
		WithOptions(controller.Options{RateLimiter: r.rateLimiter}).
		// Metadata only, and with CacheByObject without annotations: the cache
		// holds no data of a Secret.
		WatchesMetadata(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(r.requestsForSecret)).
		Complete(r)
}

// requestsForSecret lists the SopsManifests that read a Secret.
func (r *SopsManifestReconciler) requestsForSecret(ctx context.Context, secret client.Object) []reconcile.Request {
	users := &sopsv1alpha1.SopsManifestList{}
	if err := r.List(ctx, users, client.MatchingFields{keyRefIndex: client.ObjectKeyFromObject(secret).String()}); err != nil {
		logf.FromContext(ctx).Error(err, "Cannot list the users of a key Secret")
		return nil
	}
	requests := make([]reconcile.Request, len(users.Items))
	for i := range users.Items {
		requests[i].NamespacedName = client.ObjectKeyFromObject(&users.Items[i])
	}
	return requests
}
