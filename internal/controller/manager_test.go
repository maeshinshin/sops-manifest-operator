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
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

// startManager runs the controller the way main does, watching one namespace.
// Its back-off is longer than any spec, so that only a watch can recover.
func startManager(namespace string, keyNamespaces ...string) *SopsManifestReconciler {
	GinkgoHelper()
	skip := true
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:  k8sClient.Scheme(),
		Metrics: metricsserver.Options{BindAddress: "0"},
		Cache: cache.Options{DefaultNamespaces: map[string]cache.Config{namespace: {}},
			ByObject: CacheByObject(keyNamespaces)},
		Controller: config.Controller{SkipNameValidation: &skip},
	})
	Expect(err).NotTo(HaveOccurred())
	r := &SopsManifestReconciler{Client: mgr.GetClient(), KeyNamespaces: keyNamespaces,
		rateLimiter: workqueue.NewTypedItemExponentialFailureRateLimiter[reconcile.Request](time.Hour, time.Hour)}
	Expect(r.SetupWithManager(mgr)).To(Succeed())
	running, stop := context.WithCancel(ctx)
	var done sync.WaitGroup
	done.Add(1)
	go func() {
		defer GinkgoRecover()
		defer done.Done()
		Expect(mgr.Start(running)).To(Succeed())
	}()
	DeferCleanup(func() {
		stop()
		done.Wait()
	})
	Expect(mgr.GetCache().WaitForCacheSync(running)).To(BeTrue())
	return r
}

func reasonOf(sm *sopsv1alpha1.SopsManifest) func() string {
	return func() string {
		fetch(sm)
		if c := meta.FindStatusCondition(sm.Status.Conditions, sopsv1alpha1.ConditionReady); c != nil &&
			c.ObservedGeneration == sm.Generation {
			return c.Reason
		}
		return ""
	}
}

var _ = Describe("Manager", func() {
	var f *fixture
	BeforeEach(func() { f = newFixture() })

	It("recovers when the key Secret appears after the SopsManifest", func() {
		Expect(k8sClient.Delete(ctx, secret(f.ns, keySecretName))).To(Succeed())
		startManager(f.ns)
		sm := f.create("w", widgetManifest(appName, oneHost))
		Eventually(reasonOf(sm)).WithTimeout(10 * time.Second).Should(Equal(sopsv1alpha1.ReasonKeyUnavailable))
		Consistently(reasonOf(sm)).WithTimeout(time.Second).Should(Equal(sopsv1alpha1.ReasonKeyUnavailable))
		f.createKey()
		Eventually(reasonOf(sm)).WithTimeout(10 * time.Second).Should(Equal(sopsv1alpha1.ReasonApplied))
	})

	It("re-queues only the users of a changed key Secret", func() {
		r := startManager(f.ns)
		user := f.create("user", widgetManifest(appName, oneHost))
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: f.ns, Name: "other-key"},
			Data:       map[string][]byte{keyName: []byte(f.identity.String())},
		})).To(Succeed())
		other := f.create("other", widgetManifest("second", oneHost),
			func(sm *sopsv1alpha1.SopsManifest) { sm.Spec.Decryption.Age.KeyRef.Name = "other-key" })
		Eventually(reasonOf(user)).Should(Equal(sopsv1alpha1.ReasonApplied))
		Eventually(reasonOf(other)).Should(Equal(sopsv1alpha1.ReasonApplied))

		changed := secret(f.ns, keySecretName)
		Eventually(func() []reconcile.Request { return r.requestsForSecret(ctx, changed) }).Should(Equal(
			[]reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: f.ns, Name: "user"}}}))

		wrong, err := age.GenerateX25519Identity()
		Expect(err).NotTo(HaveOccurred())
		changed.Data[keyName] = []byte(wrong.String())
		Expect(k8sClient.Update(ctx, changed)).To(Succeed())
		Eventually(reasonOf(user)).WithTimeout(10 * time.Second).Should(Equal(sopsv1alpha1.ReasonDecryptFailed))
	})

	It("waits no longer than the resync period before it tries again", func() {
		skip := true
		mgr, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme:     k8sClient.Scheme(),
			Metrics:    metricsserver.Options{BindAddress: "0"},
			Controller: config.Controller{SkipNameValidation: &skip},
		})
		Expect(err).NotTo(HaveOccurred())
		r := &SopsManifestReconciler{Client: mgr.GetClient()}
		Expect(r.SetupWithManager(mgr)).To(Succeed())
		Expect(r.rateLimiter).NotTo(BeNil(), "controller-runtime would wait up to 1000 seconds")
		var longest time.Duration
		for range 30 {
			longest = max(longest, r.rateLimiter.When(reconcile.Request{}))
		}
		Expect(longest).To(Equal(resyncPeriod))
	})

	It("leaves a failure with several invalid fields to the back-off", func() {
		startManager(f.ns) // back-off is an hour
		failures := func() (n int) {
			for line := range strings.Lines(string(logs.Contents())) {
				if strings.Contains(line, "Reconciler error") && strings.Contains(line, f.ns) {
					n++
				}
			}
			return n
		}
		// The API server lists these in random order.
		sm := f.create("s", secretManifest(`"stringData":{"a b":"1","c d":"2","e f":"3","g h":"4","i j":"5","k l":"6"}`))
		Eventually(reasonOf(sm)).Should(Equal(sopsv1alpha1.ReasonApplyFailed))
		Eventually(failures).Should(Equal(1))
		Consistently(failures).WithTimeout(3 * time.Second).Should(Equal(1))
	})

	It("acts on a change of only the manifest, of only sops, and on the deletion", func() {
		startManager(f.ns)
		sm := f.create("w", widgetManifest(appName, oneHost))
		Eventually(reasonOf(sm)).Should(Equal(sopsv1alpha1.ReasonApplied))

		sm.Manifest.Raw = []byte(strings.Replace(string(sm.Manifest.Raw), `"spec":{`, `"spec":{"color":"red",`, 1))
		Expect(k8sClient.Update(ctx, sm)).To(Succeed())
		Eventually(func() any { return live(widget(f.ns, appName)).Object["spec"] }).WithTimeout(10 * time.Second).
			Should(HaveKeyWithValue("color", "red"))
		Eventually(reasonOf(sm)).Should(Equal(sopsv1alpha1.ReasonApplied))

		sm.Sops.Raw = []byte(`{"version":"3.13.3"}`)
		Expect(k8sClient.Update(ctx, sm)).To(Succeed())
		Eventually(reasonOf(sm)).WithTimeout(10 * time.Second).ShouldNot(BeElementOf("", sopsv1alpha1.ReasonApplied))

		Expect(k8sClient.Delete(ctx, sm)).To(Succeed())
		Eventually(func() bool {
			w := widget(f.ns, appName)
			return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(w), w))
		}).WithTimeout(10 * time.Second).Should(BeTrue())
	})

	It("keeps no annotation or managedFields of a Secret in the cache", func() {
		r := startManager(f.ns)
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: f.ns, Name: "applied",
				Annotations: map[string]string{corev1.LastAppliedConfigAnnotation: `{"data":{"a":"b25l"}}`}},
		}, client.FieldOwner("kubectl"))).To(Succeed())
		cached := &metav1.PartialObjectMetadata{}
		cached.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
		Eventually(func() error {
			return r.Get(ctx, client.ObjectKey{Namespace: f.ns, Name: "applied"}, cached)
		}).Should(Succeed())
		Expect(cached.Annotations).To(BeEmpty())
		Expect(cached.ManagedFields).To(BeEmpty())
	})

	It("never shows a value that the API server quotes in a rejection", func() {
		const value, second = "Leaked_Value_one", "Leaked_Value_two"
		startManager(f.ns)
		// The first is refused on create, the second on apply to an existing object.
		sm := f.create("w", widgetManifest(appName, value))
		Eventually(reasonOf(sm)).Should(Equal(sopsv1alpha1.ReasonApplyFailed))
		f.update(sm, widgetManifest(appName, oneHost))
		Eventually(reasonOf(sm)).Should(Equal(sopsv1alpha1.ReasonApplied))
		f.update(sm, widgetManifest(appName, second))
		Eventually(reasonOf(sm)).Should(Equal(sopsv1alpha1.ReasonApplyFailed))

		_, err := reconcileWith(newReconciler(), sm)
		Expect(err).To(HaveOccurred())
		c := expectReady(sm, sopsv1alpha1.ReasonApplyFailed)
		Expect(c.Message).To(And(ContainSubstring("Invalid"), ContainSubstring("spec.hostnames[0]")))
		Expect(err.Error()).To(Equal(c.Message))
		// The logger did see the failures.
		Eventually(func() string { return string(logs.Contents()) }).Should(ContainSubstring(c.Message))
		Expect(string(logs.Contents())).NotTo(Or(ContainSubstring(value), ContainSubstring(second)))
		status, err := json.Marshal(sm.Status)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(status)).NotTo(ContainSubstring(second))
	})

	It("does not log a warning of the API server that quotes a value", func() {
		const value = "quoted-by-a-warning.example.com"
		fail := admissionv1.Fail
		policy := &admissionv1.ValidatingAdmissionPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: f.ns},
			Spec: admissionv1.ValidatingAdmissionPolicySpec{
				FailurePolicy: &fail,
				MatchConstraints: &admissionv1.MatchResources{
					NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{corev1.LabelMetadataName: f.ns}},
					ResourceRules: []admissionv1.NamedRuleWithOperations{{RuleWithOperations: admissionv1.RuleWithOperations{
						Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update},
						Rule: admissionv1.Rule{APIGroups: []string{"example.com"}, APIVersions: []string{"v1"},
							Resources: []string{"widgets"}},
					}}},
				},
				Validations: []admissionv1.Validation{{Expression: "false",
					MessageExpression: "'saw ' + object.spec.hostnames[0]"}},
			},
		}
		binding := &admissionv1.ValidatingAdmissionPolicyBinding{
			ObjectMeta: metav1.ObjectMeta{Name: f.ns},
			Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{PolicyName: f.ns,
				ValidationActions: []admissionv1.ValidationAction{admissionv1.Warn}},
		}
		Expect(k8sClient.Create(ctx, policy)).To(Succeed())
		Expect(k8sClient.Create(ctx, binding)).To(Succeed())
		DeferCleanup(func() {
			Expect(k8sClient.Delete(ctx, binding)).To(Succeed())
			Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
		})
		var warned warnings
		listening := rest.CopyConfig(cfg)
		listening.WarningHandler = &warned
		probe, err := client.New(listening, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() string {
			w := widget(f.ns, "probe")
			w.Object["spec"] = map[string]any{"hostnames": []any{"probe.example.com"}}
			Expect(probe.Create(ctx, w, client.DryRunAll)).To(Succeed())
			return warned.String()
		}).WithTimeout(30 * time.Second).Should(ContainSubstring("saw probe.example.com"))

		startManager(f.ns)
		sm := f.create("w", widgetManifest(appName, value))
		Eventually(reasonOf(sm)).Should(Equal(sopsv1alpha1.ReasonApplied))
		Expect(string(logs.Contents())).NotTo(ContainSubstring(value))
	})
})

// warnings collects the warnings of the API server.
type warnings struct {
	mu   sync.Mutex
	text string
}

func (w *warnings) HandleWarningHeader(_ int, _, text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.text += text + "\n"
}

func (w *warnings) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.text
}
