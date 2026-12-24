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
	"bytes"
	"crypto/rand"
	"fmt"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/getsops/sops/v3/pgp"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

var _ = Describe("Apply", func() {
	var f *fixture
	BeforeEach(func() { f = newFixture() })

	It("applies a Secret with stringData folded into data and removes a key that left the manifest", func() {
		sm := f.create("s", secretManifest(
			`"type":"Opaque","data":{"a":"b25l"},"stringData":{"b":"two","c":"three"}`))
		apply(sm)
		got := secret(f.ns, appName)
		Expect(got.Type).To(Equal(corev1.SecretTypeOpaque))
		Expect(got.Data).To(Equal(map[string][]byte{"a": []byte("one"), "b": []byte("two"), "c": []byte("three")}))
		Expect(sm.Status.Target).To(Equal(&sopsv1alpha1.TargetReference{
			APIVersion: "v1", Kind: "Secret", Namespace: f.ns, Name: appName}))
		Expect(sm.Status.ObservedGeneration).To(Equal(sm.Generation))

		f.update(sm, secretManifest(`"type":"Opaque","stringData":{"b":"two"}`))
		apply(sm)
		Expect(secret(f.ns, appName).Data).To(Equal(map[string][]byte{"b": []byte("two")}))
	})

	It("applies a Widget, repairs a hand edit and a hand deletion, and leaves other fields alone", func() {
		sm := f.create("w", widgetManifest(appName, oneHost))
		apply(sm)
		w := live(widget(f.ns, appName))
		Expect(hostnames(w)).To(Equal([]string{oneHost}))

		Expect(unstructured.SetNestedStringSlice(w.Object, []string{"edited.example.com"}, "spec", "hostnames")).To(Succeed())
		Expect(unstructured.SetNestedField(w.Object, "red", "spec", "color")).To(Succeed())
		Expect(k8sClient.Update(ctx, w)).To(Succeed())
		apply(sm)
		w = live(widget(f.ns, appName))
		Expect(hostnames(w)).To(Equal([]string{oneHost}))
		Expect(w.Object["spec"]).To(HaveKeyWithValue("color", "red"))

		Expect(k8sClient.Delete(ctx, w)).To(Succeed())
		apply(sm)
		Expect(hostnames(live(widget(f.ns, appName)))).To(Equal([]string{oneHost}))
	})

	It("re-queues after 5 minutes and writes nothing when nothing changed", func() {
		sm := f.create("w", widgetManifest(appName, oneHost))
		apply(sm)
		version, target := sm.ResourceVersion, live(widget(f.ns, appName)).GetResourceVersion()
		result, err := reconcileWith(newReconciler(), sm)
		Expect(err).NotTo(HaveOccurred())
		Expect(result.RequeueAfter).To(Equal(5 * time.Minute))
		fetch(sm)
		Expect(sm.ResourceVersion).To(Equal(version))
		Expect(live(widget(f.ns, appName)).GetResourceVersion()).To(Equal(target))
	})

	It("reports a missing key Secret or key as KeyUnavailable", func() {
		sm := f.create("w", widgetManifest(appName, oneHost), func(sm *sopsv1alpha1.SopsManifest) {
			sm.Spec.Decryption.Age.KeyRef.Name = absent
		})
		refuse(sm, sopsv1alpha1.ReasonKeyUnavailable)
		f.update(sm, widgetManifest(appName, oneHost), func(sm *sopsv1alpha1.SopsManifest) {
			sm.Spec.Decryption.Age.KeyRef.Name, sm.Spec.Decryption.Age.KeyRef.Key = keySecretName, absent
		})
		refuse(sm, sopsv1alpha1.ReasonKeyUnavailable)
	})

	It("reports a missing PGP key or passphrase Secret as KeyUnavailable", func() {
		sm := f.create("w", widgetManifest(appName, oneHost), func(sm *sopsv1alpha1.SopsManifest) {
			sm.Spec.Decryption = sopsv1alpha1.DecryptionSource{PGP: &sopsv1alpha1.PGPSource{
				KeyRef:        sopsv1alpha1.SecretKeySelector{Name: keySecretName, Key: keyName},
				PassphraseRef: &sopsv1alpha1.SecretKeySelector{Name: "passphrase", Key: "p"},
			}}
		})
		Expect(refuse(sm, sopsv1alpha1.ReasonKeyUnavailable).Message).To(ContainSubstring(f.ns + "/passphrase"))
		Expect(sm.KeyRefs()).To(HaveLen(2))
	})

	It("applies with a passphrase-protected PGP key from Secrets", func() {
		const passphrase, keys = "example passphrase", "locked"
		entity, err := openpgp.NewEntity("test", "", "test@example.com", nil)
		Expect(err).NotTo(HaveOccurred())

		dataKey := make([]byte, 32)
		_, _ = rand.Read(dataKey)
		var message bytes.Buffer
		armored, err := armor.Encode(&message, "PGP MESSAGE", nil)
		Expect(err).NotTo(HaveOccurred())
		plain, err := openpgp.Encrypt(armored, []*openpgp.Entity{entity}, nil, nil, nil)
		Expect(err).NotTo(HaveOccurred())
		_, err = plain.Write(dataKey)
		Expect(err).NotTo(HaveOccurred())
		Expect(plain.Close()).To(Succeed())
		Expect(armored.Close()).To(Succeed())
		master := &pgp.MasterKey{
			Fingerprint:  fmt.Sprintf("%X", entity.PrimaryKey.Fingerprint),
			EncryptedKey: message.String(),
		}

		Expect(entity.EncryptPrivateKeys([]byte(passphrase), nil)).To(Succeed())
		var private bytes.Buffer
		armored, err = armor.Encode(&private, openpgp.PrivateKeyType, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(entity.SerializePrivateWithoutSigning(armored, nil)).To(Succeed())
		Expect(armored.Close()).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: f.ns, Name: keys},
			Data:       map[string][]byte{"private.asc": private.Bytes(), "phrase.txt": []byte(passphrase)},
		})).To(Succeed())

		sm := f.create("w", widgetManifest(appName, oneHost), func(sm *sopsv1alpha1.SopsManifest) {
			sm.Manifest, sm.Sops = sealFor(widgetManifest(appName, oneHost), dataKey, master)
			sm.Spec.Decryption = sopsv1alpha1.DecryptionSource{PGP: &sopsv1alpha1.PGPSource{
				KeyRef:        sopsv1alpha1.SecretKeySelector{Name: keys, Key: "private.asc"},
				PassphraseRef: &sopsv1alpha1.SecretKeySelector{Name: keys, Key: "phrase.txt"},
			}}
		})
		apply(sm)
		Expect(hostnames(live(widget(f.ns, appName)))).To(Equal([]string{oneHost}))
	})

	It("takes a bare stringData for an absent one", func() {
		sm := f.create("s", secretManifest(`"data":{"a":"b25l"},"stringData":null`))
		apply(sm)
		Expect(secret(f.ns, appName).Data).To(Equal(map[string][]byte{"a": []byte("one")}))
	})

	DescribeTable("refuses metadata that would make its own object somebody else's",
		func(metadata, field string) {
			sm := f.create("w", `{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"app",`+metadata+`}}`)
			c := refuse(sm, sopsv1alpha1.ReasonInvalidManifest)
			Expect(c.Message).To(And(ContainSubstring(field), ContainSubstring("remove it")))
			w := widget(f.ns, appName)
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(w), w))).To(BeTrue())
		},
		Entry("a controller ownerReference", `"ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap",`+
			`"name":"other","uid":"other-uid","controller":true}]`, "manifest.metadata.ownerReferences"),
		Entry("the tracking id of Argo CD", `"annotations":{"argocd.argoproj.io/tracking-id":"x:y"}`,
			"argocd.argoproj.io/tracking-id"),
	)

	It("refuses stringData that does not hold strings as InvalidManifest", func() {
		sm := f.create("s", secretManifest(`"stringData":{"a":1}`))
		refuse(sm, sopsv1alpha1.ReasonInvalidManifest)
	})

	It("reports a file the key cannot open as DecryptFailed", func() {
		other := newFixture()
		sm := other.build("w", widgetManifest(appName, oneHost))
		sm.Namespace = f.ns
		Expect(k8sClient.Create(ctx, sm)).To(Succeed())
		refuse(sm, sopsv1alpha1.ReasonDecryptFailed)
	})

	It("refuses a manifest of another namespace as InvalidManifest", func() {
		sm := f.create("w", `{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"app","namespace":"other"}}`)
		refuse(sm, sopsv1alpha1.ReasonInvalidManifest)
	})

	It("refuses a manifest without a name as InvalidManifest", func() {
		sm := f.create("w", `{"apiVersion":"example.com/v1","kind":"Widget","metadata":{}}`)
		Expect(refuse(sm, sopsv1alpha1.ReasonInvalidManifest).Message).To(ContainSubstring("manifest.metadata.name"))
	})

	It("reports an unknown kind as ApplyFailed", func() {
		sm := f.create("w", `{"apiVersion":"example.com/v1","kind":"Gadget","metadata":{"name":"app"}}`)
		refuse(sm, sopsv1alpha1.ReasonApplyFailed)
	})

	It("reports a kind the operator has no rights on as NotPermitted and names both possible causes", func() {
		sm := f.create("w", widgetManifest(appName, oneHost))
		r := newReconciler()
		r.Direct = limitedClient()
		_, err := reconcileWith(r, sm)
		Expect(err).To(HaveOccurred())
		c := expectReady(sm, sopsv1alpha1.ReasonNotPermitted)
		Expect(c.Message).To(And(ContainSubstring("widgets.example.com"), ContainSubstring("RBAC"),
			ContainSubstring("admission")))
		Expect(err.Error()).To(Equal(c.Message))
		Expect(sm.Status.Target).To(BeNil())
	})
})
