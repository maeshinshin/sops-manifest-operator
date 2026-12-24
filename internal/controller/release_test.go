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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

var _ = Describe("Release", func() {
	var f *fixture
	var cluster string
	BeforeEach(func() {
		f = newFixture()
		cluster = f.ns + "-cw"
	})

	clusterWidget := func() *unstructured.Unstructured {
		return object("example.com/v1", "ClusterWidget", "", cluster)
	}
	clusterManifest := func() string {
		return `{"apiVersion":"example.com/v1","kind":"ClusterWidget","metadata":{"name":"` + cluster +
			`"},"spec":{"hostnames":["` + oneHost + `"]}}`
	}
	exists := func(u *unstructured.Unstructured) bool {
		GinkgoHelper()
		err := k8sClient.Get(ctx, client.ObjectKeyFromObject(u), u)
		if apierrors.IsNotFound(err) {
			return false
		}
		Expect(err).NotTo(HaveOccurred())
		return true
	}
	remove := func(sm *sopsv1alpha1.SopsManifest) {
		GinkgoHelper()
		Expect(k8sClient.Delete(ctx, sm)).To(Succeed())
		_, err := reconcileWith(newReconciler(), sm)
		Expect(err).NotTo(HaveOccurred())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(sm), sm))).To(BeTrue())
	}
	manifest := widgetManifest(appName, oneHost)

	It("holds a finalizer for a namespaced target with Delete and gives it no ownerReference", func() {
		sm := f.create("w", manifest)
		apply(sm)
		Expect(live(widget(f.ns, appName)).GetOwnerReferences()).To(BeEmpty())
		Expect(sm.Finalizers).To(Equal([]string{targetFinalizer}))
		remove(sm)
		Expect(exists(widget(f.ns, appName))).To(BeFalse())
	})

	It("keeps the target when Retain and the deletion both come before a reconcile", func() {
		sm := f.create("w", manifest)
		apply(sm)
		f.update(sm, manifest, retain)
		remove(sm)
		// envtest has no garbage collector: an ownerReference is what would delete it.
		Expect(live(widget(f.ns, appName)).GetOwnerReferences()).To(BeEmpty())
	})

	It("deletes the target after Retain became Delete while the key is missing", func() {
		sm := f.create("w", manifest, retain)
		apply(sm)
		f.update(sm, manifest, func(sm *sopsv1alpha1.SopsManifest) {
			sm.Spec.DeletionPolicy = sopsv1alpha1.DeletionPolicyDelete
			sm.Spec.Decryption.Age.KeyRef.Name = absent
		})
		refuse(sm, sopsv1alpha1.ReasonKeyUnavailable)
		remove(sm)
		Expect(exists(widget(f.ns, appName))).To(BeFalse())
	})

	It("finishes after a Secret was deleted by hand, and the name applies again", func() {
		manifest := secretManifest(`"stringData":{"a":"one"}`)
		sm := f.create("s", manifest)
		apply(sm)
		Expect(secret(f.ns, appName).OwnerReferences).To(BeEmpty())
		Expect(k8sClient.Delete(ctx, secret(f.ns, appName))).To(Succeed())
		remove(sm)
		apply(f.create("s", manifest))
		Expect(secret(f.ns, appName).Data).To(HaveKeyWithValue("a", []byte("one")))
	})

	It("deletes a SopsManifest in Conflict and leaves the foreign object alone", func() {
		Expect(k8sClient.Create(ctx, widget(f.ns, appName))).To(Succeed())
		before := live(widget(f.ns, appName)).GetResourceVersion()
		sm := f.create("w", manifest)
		refuse(sm, sopsv1alpha1.ReasonConflict)
		Expect(sm.Finalizers).To(Equal([]string{targetFinalizer}))
		remove(sm)
		Expect(live(widget(f.ns, appName)).GetResourceVersion()).To(Equal(before))
	})

	It("holds a finalizer for a cluster-scoped target with Delete and deletes it without the key", func() {
		sm := f.create("c", clusterManifest())
		apply(sm)
		Expect(sm.Finalizers).To(Equal([]string{targetFinalizer}))
		Expect(sm.Status.Target.Namespace).To(BeEmpty())
		Expect(live(clusterWidget()).GetOwnerReferences()).To(BeEmpty())
		f.update(sm, clusterManifest(), func(sm *sopsv1alpha1.SopsManifest) {
			sm.Spec.Decryption.Age.KeyRef.Name = absent
		})
		remove(sm)
		Expect(exists(clusterWidget())).To(BeFalse())
	})

	It("leaves a cluster-scoped target with Retain and holds no finalizer", func() {
		sm := f.create("c", clusterManifest(), retain)
		apply(sm)
		Expect(sm.Finalizers).To(BeEmpty())
		remove(sm)
		Expect(exists(clusterWidget())).To(BeTrue())
	})

	It("drops the finalizer on a change to Retain even without the key", func() {
		c := f.create("c", clusterManifest())
		apply(c)
		w := f.create("w", manifest)
		apply(w)
		noKey := func(sm *sopsv1alpha1.SopsManifest) {
			retain(sm)
			sm.Spec.Decryption.Age.KeyRef.Name = absent
		}
		f.update(c, clusterManifest(), noKey)
		refuse(c, sopsv1alpha1.ReasonKeyUnavailable)
		Expect(c.Finalizers).To(BeEmpty())
		f.update(w, manifest, noKey)
		refuse(w, sopsv1alpha1.ReasonKeyUnavailable)
		Expect(w.Finalizers).To(BeEmpty())
	})

	It("finishes deletion when the cluster-scoped target is already gone", func() {
		sm := f.create("c", clusterManifest())
		apply(sm)
		Expect(k8sClient.Delete(ctx, clusterWidget())).To(Succeed())
		remove(sm)
	})

	It("finishes deletion when the CRD of the cluster-scoped target is already gone", func() {
		sm := f.create("c", clusterManifest())
		apply(sm)
		// The kind of the record is one that no CRD serves.
		sm.Status.Target.Kind = "Vanished"
		Expect(k8sClient.Status().Update(ctx, sm)).To(Succeed())
		f.update(sm, `{"apiVersion":"example.com/v1","kind":"Vanished","metadata":{"name":"x"}}`)
		remove(sm)
	})

	It("deletes the object the manifest names when the record still names another", func() {
		sm := f.create("c", clusterManifest())
		apply(sm)
		sm.Status.Target.Name = "stale"
		Expect(k8sClient.Status().Update(ctx, sm)).To(Succeed())
		remove(sm)
		Expect(exists(clusterWidget())).To(BeFalse())
	})

	It("does not delete an object that no longer carries its label", func() {
		sm := f.create("c", clusterManifest())
		apply(sm)
		w := live(clusterWidget())
		w.SetLabels(nil)
		Expect(k8sClient.Update(ctx, w)).To(Succeed())
		remove(sm)
		Expect(exists(clusterWidget())).To(BeTrue())
	})

	It("does not delete an object that changes between the label check and the delete", func() {
		sm := f.create("c", clusterManifest())
		apply(sm)
		Expect(k8sClient.Delete(ctx, sm)).To(Succeed())
		r := newReconciler()
		r.Direct = &interfering{Client: k8sClient, beforeWrite: func() {
			w := live(clusterWidget())
			w.SetLabels(nil)
			Expect(k8sClient.Update(ctx, w)).To(Succeed())
		}}
		_, err := reconcileWith(r, sm)
		Expect(err).To(HaveOccurred())
		Expect(exists(clusterWidget())).To(BeTrue())
	})

	It("lets go of a SopsManifest whose target it was never allowed to read", func() {
		sm := f.create("c", clusterManifest())
		sm.Finalizers = []string{targetFinalizer}
		Expect(k8sClient.Update(ctx, sm)).To(Succeed())
		Expect(k8sClient.Delete(ctx, sm)).To(Succeed())
		r := newReconciler()
		r.Direct = limitedClient()
		_, err := reconcileWith(r, sm)
		Expect(err).NotTo(HaveOccurred())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(sm), sm))).To(BeTrue())
	})

	It("deletes the old target when the target changes", func() {
		sm := f.create("c", clusterManifest())
		apply(sm)
		f.update(sm, manifest)
		apply(sm)
		Expect(exists(clusterWidget())).To(BeFalse())
		Expect(exists(widget(f.ns, appName))).To(BeTrue())
		Expect(sm.Status.Target.Kind).To(Equal("Widget"))
		f.update(sm, widgetManifest("next", oneHost))
		apply(sm)
		Expect(exists(widget(f.ns, appName))).To(BeFalse())
		Expect(exists(widget(f.ns, "next"))).To(BeTrue())
	})

	It("keeps the old target without its label under Retain", func() {
		sm := f.create("w", manifest, retain)
		apply(sm)
		f.update(sm, widgetManifest("next", oneHost))
		apply(sm)
		old := live(widget(f.ns, appName))
		Expect(old.GetLabels()).NotTo(HaveKey(ownerLabel))
		Expect(sm.Status.Target.Name).To(Equal("next"))
	})

	It("keeps the old target when the new name conflicts", func() {
		sm := f.create("w", manifest)
		apply(sm)
		taken := widget(f.ns, "taken")
		Expect(k8sClient.Create(ctx, taken)).To(Succeed())
		f.update(sm, widgetManifest("taken", oneHost))
		refuse(sm, sopsv1alpha1.ReasonConflict)
		Expect(exists(widget(f.ns, appName))).To(BeTrue())
		Expect(sm.Status.Target.Name).To(Equal("app"))
	})

	named := func(name string) *unstructured.Unstructured {
		return object("example.com/v1", "ClusterWidget", "", cluster+"-"+name)
	}
	namedManifest := func(name string) string {
		return `{"apiVersion":"example.com/v1","kind":"ClusterWidget","metadata":{"name":"` + cluster + "-" + name + `"}}`
	}
	// stuck moves a SopsManifest from a to b while a cannot be deleted.
	stuck := func() *sopsv1alpha1.SopsManifest {
		GinkgoHelper()
		sm := f.create("c", namedManifest("a"))
		apply(sm)
		f.update(sm, namedManifest("b"))
		r := newReconciler()
		r.Direct = noDelete{k8sClient}
		_, err := reconcileWith(r, sm)
		Expect(err).To(HaveOccurred())
		expectReady(sm, sopsv1alpha1.ReasonApplyFailed)
		Expect(exists(named("a"))).To(BeTrue())
		return sm
	}

	It("keeps the old target while the new one fails to apply", func() {
		sm := f.create("w", manifest)
		apply(sm)
		f.update(sm, widgetManifest("next", "Not_A_Host"))
		refuse(sm, sopsv1alpha1.ReasonApplyFailed)
		Expect(exists(widget(f.ns, appName))).To(BeTrue())
		Expect(sm.Status.Target.Name).To(Equal("next"))
		Expect(sm.Status.PreviousTargets).To(HaveExactElements(HaveField("Name", appName)))
		f.update(sm, widgetManifest("next", oneHost))
		apply(sm)
		Expect(exists(widget(f.ns, appName))).To(BeFalse())
		Expect(sm.Status.PreviousTargets).To(BeEmpty())
	})

	It("releases every target it still holds when the target moves again", func() {
		sm := stuck()
		f.update(sm, namedManifest("c"))
		apply(sm)
		Expect(exists(named("a"))).To(BeFalse())
		Expect(exists(named("b"))).To(BeFalse())
		Expect(exists(named("c"))).To(BeTrue())
		Expect(sm.Status.PreviousTargets).To(BeEmpty())
	})

	It("releases every target it still holds on deletion", func() {
		sm := stuck()
		f.update(sm, namedManifest("c"))
		r := newReconciler()
		r.Direct = noDelete{k8sClient}
		_, err := reconcileWith(r, sm)
		Expect(err).To(HaveOccurred())
		remove(sm)
		for _, name := range []string{"a", "b", "c"} {
			Expect(exists(named(name))).To(BeFalse(), name)
		}
	})

	It("does not delete a target that becomes current again", func() {
		sm := stuck()
		before := live(named("a")).GetUID()
		f.update(sm, namedManifest("a"))
		apply(sm)
		Expect(live(named("a")).GetUID()).To(Equal(before))
		Expect(exists(named("b"))).To(BeFalse())
		Expect(sm.Status.PreviousTargets).To(BeEmpty())
	})

	It("does not release the object it has just applied under another apiVersion", func() {
		sm := f.create("w", manifest)
		apply(sm)
		// The record names the same object in another version of its API.
		sm.Status.Target.APIVersion = "example.com/v0"
		Expect(k8sClient.Status().Update(ctx, sm)).To(Succeed())
		before := live(widget(f.ns, appName)).GetUID()
		r := newReconciler()
		r.Direct = &sameObject{Client: k8sClient}
		_, err := reconcileWith(r, sm)
		Expect(err).NotTo(HaveOccurred())
		Expect(live(widget(f.ns, appName)).GetUID()).To(Equal(before))
	})

	// The API server orphans the pods of these two unless a delete says otherwise.
	for _, workload := range []struct{ apiVersion, kind, spec string }{
		{"batch/v1", "Job",
			`{"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"a","image":"example.com/a"}]}}}`},
		{"v1", "ReplicationController", `{"selector":{"a":"b"},"template":{"metadata":{"labels":{"a":"b"}},` +
			`"spec":{"containers":[{"name":"a","image":"example.com/a"}]}}}`},
	} {
		of := func(name string) string {
			return `{"apiVersion":"` + workload.apiVersion + `","kind":"` + workload.kind +
				`","metadata":{"name":"` + name + `"},"spec":` + workload.spec + `}`
		}

		It("deletes a "+workload.kind+" without orphaning its pods", func() {
			sm := f.create("w", of(appName))
			apply(sm)
			remove(sm)
			// envtest has no garbage collector: an orphaning delete leaves the object with a finalizer.
			Expect(exists(object(workload.apiVersion, workload.kind, f.ns, appName))).To(BeFalse())
		})

		It("deletes the old "+workload.kind+" of a renamed target without orphaning its pods", func() {
			sm := f.create("w", of(appName))
			apply(sm)
			f.update(sm, of("two"))
			apply(sm)
			Expect(exists(object(workload.apiVersion, workload.kind, f.ns, appName))).To(BeFalse())
		})
	}

	controls := true
	for _, mark := range []struct {
		name string
		set  func(*unstructured.Unstructured)
	}{
		{"the Argo CD tracking annotation", func(u *unstructured.Unstructured) {
			u.SetAnnotations(map[string]string{argoTrackingAnnotation: "app:example.com/Widget:ns/app"})
		}},
		{"a controller ownerReference", func(u *unstructured.Unstructured) {
			u.SetOwnerReferences([]metav1.OwnerReference{
				{APIVersion: "v1", Kind: "ConfigMap", Name: "other", UID: "other-uid", Controller: &controls}})
		}},
	} {
		applyAndMark := func() *sopsv1alpha1.SopsManifest {
			GinkgoHelper()
			sm := f.create("w", manifest)
			apply(sm)
			u := live(widget(f.ns, appName))
			mark.set(u)
			Expect(k8sClient.Update(ctx, u)).To(Succeed())
			return sm
		}
		expectLetGo := func() {
			GinkgoHelper()
			Expect(exists(widget(f.ns, appName))).To(BeTrue())
			Expect(live(widget(f.ns, appName)).GetLabels()).NotTo(HaveKey(ownerLabel))
		}

		It("lets go of a target that got "+mark.name+" when the SopsManifest is deleted", func() {
			remove(applyAndMark())
			expectLetGo()
		})

		It("lets go of an old target that got "+mark.name+" after a rename", func() {
			sm := applyAndMark()
			f.update(sm, widgetManifest("two", oneHost))
			apply(sm)
			Expect(sm.Status.PreviousTargets).To(BeEmpty())
			expectLetGo()
		})
	}
})
