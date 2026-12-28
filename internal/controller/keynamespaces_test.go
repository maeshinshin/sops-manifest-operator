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
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

// secretCounter counts the Secrets read by name.
type secretCounter struct {
	client.Client
	read []string
}

func (c *secretCounter) Get(ctx context.Context, key client.ObjectKey, obj client.Object,
	opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.Secret); ok {
		c.read = append(c.read, key.String())
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

var _ = Describe("Key namespaces", func() {
	// keys is the namespace of the key; f is that of the SopsManifest.
	var f, keys *fixture
	var direct *secretCounter

	BeforeEach(func() {
		keys = newFixture()
		f = &fixture{ns: newNamespace(), identity: keys.identity}
		direct = &secretCounter{Client: k8sClient}
	})

	elsewhere := func(sm *sopsv1alpha1.SopsManifest) { sm.Spec.Decryption.Age.KeyRef.Namespace = &keys.ns }
	run := func(sm *sopsv1alpha1.SopsManifest, namespaces ...string) error {
		_, err := reconcileWith(&SopsManifestReconciler{Client: k8sClient, Direct: direct, KeyNamespaces: namespaces}, sm)
		return err
	}
	refused := func(sm *sopsv1alpha1.SopsManifest, namespace string) {
		GinkgoHelper()
		c := expectReady(sm, sopsv1alpha1.ReasonKeyUnavailable)
		Expect(c.Message).To(ContainSubstring(
			`--key-namespaces (chart value keyNamespaces) does not list namespace "` + namespace + `"`))
		Expect(direct.read).To(BeEmpty())
	}

	It("reads a key from every namespace without the setting", func() {
		sm := f.create("w", widgetManifest(appName, oneHost), elsewhere)
		Expect(run(sm)).To(Succeed())
		expectReady(sm, sopsv1alpha1.ReasonApplied)
	})

	It("reads a key from a listed namespace", func() {
		sm := f.create("w", widgetManifest(appName, oneHost), elsewhere)
		Expect(run(sm, "sops-system", keys.ns)).To(Succeed())
		expectReady(sm, sopsv1alpha1.ReasonApplied)
	})

	It("does not ask for a key in an unlisted namespace", func() {
		sm := f.create("w", widgetManifest(appName, oneHost), elsewhere)
		Expect(run(sm, "sops-system")).NotTo(Succeed())
		refused(sm, keys.ns)
	})

	It("counts an omitted namespace as that of the SopsManifest", func() {
		sm := keys.create("w", widgetManifest(appName, oneHost))
		Expect(run(sm, "sops-system")).NotTo(Succeed())
		refused(sm, keys.ns)
		Expect(run(sm, keys.ns)).To(Succeed())
		expectReady(sm, sopsv1alpha1.ReasonApplied)
	})

	It("deletes the target when the key has since been forbidden", func() {
		sm := f.create("w", widgetManifest(appName, oneHost), elsewhere)
		Expect(run(sm)).To(Succeed())
		Expect(k8sClient.Delete(ctx, sm)).To(Succeed())
		direct.read = nil
		Expect(run(sm, "sops-system")).To(Succeed())
		Expect(direct.read).To(BeEmpty())
		w := widget(f.ns, appName)
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(w), w))).To(BeTrue())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(sm), sm))).To(BeTrue())
	})

	It("keeps the target of a switch to Retain although the key is forbidden", func() {
		sm := f.create("w", widgetManifest(appName, oneHost), elsewhere)
		Expect(run(sm)).To(Succeed())
		fetch(sm)
		Expect(sm.Finalizers).NotTo(BeEmpty())
		sm.Spec.DeletionPolicy = sopsv1alpha1.DeletionPolicyRetain
		Expect(k8sClient.Update(ctx, sm)).To(Succeed())
		direct.read = nil

		Expect(run(sm, "sops-system")).NotTo(Succeed())
		refused(sm, keys.ns)
		Expect(sm.Finalizers).To(BeEmpty())
		Expect(k8sClient.Delete(ctx, sm)).To(Succeed())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(sm), sm))).To(BeTrue())
		live(widget(f.ns, appName))
	})

	It("watches the Secrets of the listed namespaces only", func() {
		unlisted := &fixture{ns: newNamespace(), identity: keys.identity}
		unlisted.createKey()
		r := startManager(f.ns, keys.ns)
		listed := f.create("listed", widgetManifest(appName, oneHost), elsewhere)
		other := f.create("other", widgetManifest("second", oneHost),
			func(sm *sopsv1alpha1.SopsManifest) { sm.Spec.Decryption.Age.KeyRef.Namespace = &unlisted.ns })
		Eventually(reasonOf(listed)).Should(Equal(sopsv1alpha1.ReasonApplied))
		Eventually(reasonOf(other)).Should(Equal(sopsv1alpha1.ReasonKeyUnavailable))

		failures := func() (n int) {
			for line := range strings.Lines(string(logs.Contents())) {
				if strings.Contains(line, "Reconciler error") && strings.Contains(line, f.ns) {
					n++
				}
			}
			return n
		}
		Eventually(failures).Should(Equal(1))
		changed := secret(unlisted.ns, keySecretName)
		changed.Labels = map[string]string{"changed": "true"}
		Expect(k8sClient.Update(ctx, changed)).To(Succeed())
		Consistently(failures).WithTimeout(2 * time.Second).Should(Equal(1))

		cached := &metav1.PartialObjectMetadata{}
		cached.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
		Expect(r.Get(ctx, client.ObjectKey{Namespace: keys.ns, Name: keySecretName}, cached)).To(Succeed())
		Expect(r.Get(ctx, client.ObjectKeyFromObject(changed), cached)).To(MatchError(ContainSubstring("unknown namespace")))

		key := secret(keys.ns, keySecretName)
		key.Data[keyName] = []byte(newFixture().identity.String())
		Expect(k8sClient.Update(ctx, key)).To(Succeed())
		Eventually(reasonOf(listed)).WithTimeout(10 * time.Second).Should(Equal(sopsv1alpha1.ReasonDecryptFailed))
	})

	It("refuses blank and invalid entries", func() {
		Expect(ParseKeyNamespaces("")).To(BeEmpty())
		Expect(ParseKeyNamespaces("sops-system, keys")).To(Equal([]string{"sops-system", "keys"}))
		const blank = "blank"
		for value, message := range map[string]string{
			",": blank, " ": blank, "sops-system,": blank, "a,,b": blank,
			"Keys": `"Keys"`, "a.b": `"a.b"`, "a b": `"a b"`,
		} {
			_, err := ParseKeyNamespaces(value)
			Expect(err).To(MatchError(ContainSubstring(message)), "%q", value)
		}
	})
})
