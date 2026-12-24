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
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

const lastApplied = "kubectl.kubernetes.io/last-applied-configuration"

var _ = Describe("Ownership", func() {
	var f *fixture
	BeforeEach(func() { f = newFixture() })

	// existing creates a Widget that somebody else made.
	existing := func(mutate ...func(*unstructured.Unstructured)) *unstructured.Unstructured {
		w := widget(f.ns, "app")
		Expect(unstructured.SetNestedStringSlice(w.Object, []string{"theirs.example.com"}, "spec", "hostnames")).To(Succeed())
		for _, m := range mutate {
			m(w)
		}
		Expect(k8sClient.Create(ctx, w)).To(Succeed())
		return w
	}
	// expectConflict expects a refusal that leaves the object as it was.
	expectConflict := func(sm *sopsv1alpha1.SopsManifest, before *unstructured.Unstructured) {
		GinkgoHelper()
		refuse(sm, sopsv1alpha1.ReasonConflict)
		Expect(live(widget(f.ns, "app")).GetResourceVersion()).To(Equal(before.GetResourceVersion()))
		Expect(sm.Status.Target).To(BeNil())
	}
	manifest := widgetManifest("app", "one.example.com")

	It("updates an object it created, which carries its label and its ownerReference", func() {
		sm := f.create("w", manifest)
		apply(sm)
		w := live(widget(f.ns, "app"))
		Expect(w.GetLabels()).To(HaveKeyWithValue(ownerLabel, string(sm.UID)))
		Expect(metav1.IsControlledBy(w, sm)).To(BeTrue())
		for _, entry := range w.GetManagedFields() {
			Expect(entry.Operation).To(Equal(metav1.ManagedFieldsOperationApply))
		}
		f.update(sm, widgetManifest("app", "two.example.com"))
		apply(sm)
		Expect(hostnames(live(widget(f.ns, "app")))).To(Equal([]string{"two.example.com"}))
	})

	It("reports Conflict for an unowned object without adopt and leaves it untouched", func() {
		before := existing()
		expectConflict(f.create("w", manifest), before)
	})

	It("takes an unowned object with adopt", func() {
		existing()
		sm := f.create("w", manifest, adopt)
		apply(sm)
		w := live(widget(f.ns, "app"))
		Expect(hostnames(w)).To(Equal([]string{"one.example.com"}))
		Expect(w.GetLabels()).To(HaveKeyWithValue(ownerLabel, string(sm.UID)))
	})

	// kubectlSecret is a Secret as one of the ways of kubectl leaves it.
	kubectlSecret := func() *corev1.Secret {
		return &corev1.Secret{
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
			ObjectMeta: metav1.ObjectMeta{Namespace: f.ns, Name: "app",
				Annotations: map[string]string{lastApplied: `{"data":{"old":"b2xk"}}`}},
			Data: map[string][]byte{"a": []byte("one"), "old": []byte("old")},
		}
	}
	expectDropped := func() {
		GinkgoHelper()
		sm := f.create("s", secretManifest("app", `"stringData":{"a":"one"}`), adopt)
		apply(sm)
		got := secret(f.ns, "app")
		Expect(got.Data).To(Equal(map[string][]byte{"a": []byte("one")}))
		Expect(got.Annotations).NotTo(HaveKey(lastApplied))
	}

	for _, manager := range []string{"kubectl-client-side-apply", "kubectl-create", "kubectl-edit"} {
		It("drops a field and the annotation that "+manager+" left on an adopted object", func() {
			Expect(k8sClient.Create(ctx, kubectlSecret(), client.FieldOwner(manager))).To(Succeed())
			expectDropped()
		})
	}

	It("drops a field that kubectl apply --server-side left on an adopted object", func() {
		u := object("v1", "Secret", f.ns, "app")
		u.SetAnnotations(map[string]string{lastApplied: `{}`})
		u.Object["data"] = map[string]any{"a": "b25l", "old": "b2xk"}
		Expect(k8sClient.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner("kubectl"))).To(Succeed())
		expectDropped()
	})

	It("reports Conflict for the controller ownerReference of another object even with adopt", func() {
		controller := true
		before := existing(func(w *unstructured.Unstructured) {
			w.SetOwnerReferences([]metav1.OwnerReference{
				{APIVersion: "v1", Kind: "ConfigMap", Name: "other", UID: "other-uid", Controller: &controller}})
		})
		expectConflict(f.create("w", manifest, adopt), before)
	})

	It("reports Conflict for the label of a living SopsManifest even with adopt", func() {
		other := newFixture().create("other", manifest)
		before := existing(func(w *unstructured.Unstructured) {
			w.SetLabels(map[string]string{ownerLabel: string(other.UID)})
		})
		expectConflict(f.create("w", manifest, adopt), before)
	})

	It("reports Conflict for an object tracked by Argo CD even with adopt", func() {
		before := existing(func(w *unstructured.Unstructured) {
			w.SetAnnotations(map[string]string{"argocd.argoproj.io/tracking-id": "app:example.com/Widget:ns/app"})
		})
		expectConflict(f.create("w", manifest, adopt), before)
	})

	It("treats the label of a SopsManifest that is gone as unowned", func() {
		before := existing(func(w *unstructured.Unstructured) {
			w.SetLabels(map[string]string{ownerLabel: "00000000-0000-0000-0000-000000000000"})
		})
		sm := f.create("w", manifest)
		expectConflict(sm, before)
		f.update(sm, manifest, adopt)
		apply(sm)
	})

	It("does not overwrite an object that appears after the ownership check", func() {
		sm := f.create("w", manifest)
		r := newReconciler()
		r.Direct = &interfering{Client: k8sClient, beforeWrite: func() { existing() }}
		_, err := reconcileWith(r, sm)
		Expect(err).To(HaveOccurred())
		expectReady(sm, sopsv1alpha1.ReasonApplyFailed)
		Expect(hostnames(live(widget(f.ns, "app")))).To(Equal([]string{"theirs.example.com"}))
	})

	It("does not overwrite an object that changes after the ownership check", func() {
		existing()
		sm := f.create("w", manifest, adopt)
		apply(sm)
		f.update(sm, widgetManifest("app", "two.example.com"))
		r := newReconciler()
		r.Direct = &interfering{Client: k8sClient, beforeWrite: func() {
			w := live(widget(f.ns, "app"))
			w.SetAnnotations(map[string]string{"argocd.argoproj.io/tracking-id": "app"})
			Expect(k8sClient.Update(ctx, w)).To(Succeed())
		}}
		_, err := reconcileWith(r, sm)
		Expect(err).To(HaveOccurred())
		expectReady(sm, sopsv1alpha1.ReasonApplyFailed)
		Expect(hostnames(live(widget(f.ns, "app")))).To(Equal([]string{"one.example.com"}))
	})
})
