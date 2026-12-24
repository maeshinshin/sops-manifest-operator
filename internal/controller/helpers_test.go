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
	"crypto/rand"
	"encoding/json"
	"errors"
	"time"

	"filippo.io/age"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keys"
	sopsjson "github.com/getsops/sops/v3/stores/json"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

const (
	keySecretName = "age-key"
	// appName names the target of most specs.
	appName = "app"
	oneHost = "one.example.com"
	absent  = "absent"
	keyName = "keys.txt"
)

// fixture is a namespace of its own with an age key in it.
type fixture struct {
	ns       string
	identity *age.X25519Identity
}

func newNamespace() string {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "t-"}}
	Expect(k8sClient.Create(ctx, ns)).To(Succeed())
	return ns.Name
}

func newFixture() *fixture {
	id, err := age.GenerateX25519Identity()
	Expect(err).NotTo(HaveOccurred())
	f := &fixture{ns: newNamespace(), identity: id}
	f.createKey()
	return f
}

func (f *fixture) createKey() {
	Expect(k8sClient.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.ns, Name: keySecretName},
		Data:       map[string][]byte{keyName: []byte(f.identity.String())},
	})).To(Succeed())
}

// seal encrypts manifest the way the sops CLI does.
func (f *fixture) seal(manifest string) (runtime.RawExtension, apiextensionsv1.JSON) {
	dataKey := make([]byte, 32)
	_, _ = rand.Read(dataKey)
	master, err := sopsage.MasterKeyFromRecipient(f.identity.Recipient().String())
	Expect(err).NotTo(HaveOccurred())
	Expect(master.EncryptIfNeeded(dataKey)).To(Succeed())
	return sealFor(manifest, dataKey, master)
}

// sealFor encrypts manifest with dataKey, which master already holds encrypted.
func sealFor(manifest string, dataKey []byte, master keys.MasterKey) (runtime.RawExtension, apiextensionsv1.JSON) {
	store := sopsjson.NewStore(&config.JSONStoreConfig{})
	branches, err := store.LoadPlainFile([]byte(`{"manifest":` + manifest + `}`))
	Expect(err).NotTo(HaveOccurred())
	tree := sops.Tree{Branches: branches, Metadata: sops.Metadata{
		KeyGroups:        []sops.KeyGroup{{master}},
		EncryptedRegex:   "^(data|stringData|hostnames)$",
		MACOnlyEncrypted: true,
		LastModified:     time.Now().UTC(),
		Version:          "3.13.3",
	}}
	_, err = tree.Encrypt(dataKey, aes.NewCipher())
	Expect(err).NotTo(HaveOccurred())
	out, err := store.EmitEncryptedFile(tree)
	Expect(err).NotTo(HaveOccurred())
	var e struct {
		Manifest json.RawMessage `json:"manifest"`
		Sops     json.RawMessage `json:"sops"`
	}
	Expect(json.Unmarshal(out, &e)).To(Succeed())
	return runtime.RawExtension{Raw: e.Manifest}, apiextensionsv1.JSON{Raw: e.Sops}
}

// build returns a SopsManifest holding manifest, not yet created.
func (f *fixture) build(name, manifest string, mutate ...func(*sopsv1alpha1.SopsManifest)) *sopsv1alpha1.SopsManifest {
	sm := &sopsv1alpha1.SopsManifest{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.ns, Name: name},
		Spec: sopsv1alpha1.SopsManifestSpec{Decryption: sopsv1alpha1.DecryptionSource{
			Age: &sopsv1alpha1.AgeSource{KeyRef: sopsv1alpha1.SecretKeySelector{Name: keySecretName, Key: keyName}},
		}},
	}
	sm.Manifest, sm.Sops = f.seal(manifest)
	for _, m := range mutate {
		m(sm)
	}
	return sm
}

func (f *fixture) create(name, manifest string, mutate ...func(*sopsv1alpha1.SopsManifest)) *sopsv1alpha1.SopsManifest {
	sm := f.build(name, manifest, mutate...)
	Expect(k8sClient.Create(ctx, sm)).To(Succeed())
	return sm
}

// update replaces the manifest and applies the mutations.
func (f *fixture) update(sm *sopsv1alpha1.SopsManifest, manifest string, mutate ...func(*sopsv1alpha1.SopsManifest)) {
	fetch(sm)
	sm.Manifest, sm.Sops = f.seal(manifest)
	for _, m := range mutate {
		m(sm)
	}
	Expect(k8sClient.Update(ctx, sm)).To(Succeed())
}

func adopt(sm *sopsv1alpha1.SopsManifest) { sm.Spec.Adopt = true }

func retain(sm *sopsv1alpha1.SopsManifest) {
	sm.Spec.DeletionPolicy = sopsv1alpha1.DeletionPolicyRetain
}

func newReconciler() *SopsManifestReconciler {
	return &SopsManifestReconciler{Client: k8sClient, Direct: k8sClient}
}

func reconcileWith(r *SopsManifestReconciler, sm *sopsv1alpha1.SopsManifest) (reconcile.Result, error) {
	return r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sm)})
}

// apply reconciles and expects success.
func apply(sm *sopsv1alpha1.SopsManifest) {
	GinkgoHelper()
	_, err := reconcileWith(newReconciler(), sm)
	Expect(err).NotTo(HaveOccurred())
	expectReady(sm, sopsv1alpha1.ReasonApplied)
}

// refuse reconciles and expects a failure with this reason.
func refuse(sm *sopsv1alpha1.SopsManifest, reason string) *metav1.Condition {
	GinkgoHelper()
	_, err := reconcileWith(newReconciler(), sm)
	Expect(err).To(HaveOccurred())
	return expectReady(sm, reason)
}

func fetch(sm *sopsv1alpha1.SopsManifest) {
	GinkgoHelper()
	Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sm), sm)).To(Succeed())
}

func expectReady(sm *sopsv1alpha1.SopsManifest, reason string) *metav1.Condition {
	GinkgoHelper()
	fetch(sm)
	c := meta.FindStatusCondition(sm.Status.Conditions, sopsv1alpha1.ConditionReady)
	Expect(c).NotTo(BeNil())
	Expect(c.Reason).To(Equal(reason), c.Message)
	status := metav1.ConditionFalse
	if reason == sopsv1alpha1.ReasonApplied {
		status = metav1.ConditionTrue
	}
	Expect(c.Status).To(Equal(status))
	return c
}

func object(apiVersion, kind, ns, name string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion(apiVersion)
	u.SetKind(kind)
	u.SetNamespace(ns)
	u.SetName(name)
	return u
}

func live(u *unstructured.Unstructured) *unstructured.Unstructured {
	GinkgoHelper()
	Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(u), u)).To(Succeed())
	return u
}

func widget(ns, name string) *unstructured.Unstructured {
	return object("example.com/v1", "Widget", ns, name)
}

func widgetManifest(name, hostname string) string {
	return `{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"` + name +
		`"},"spec":{"hostnames":["` + hostname + `"]}}`
}

func secretManifest(data string) string {
	return `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"` + appName + `"},` + data + `}`
}

func hostnames(u *unstructured.Unstructured) []string {
	got, _, err := unstructured.NestedStringSlice(u.Object, "spec", "hostnames")
	Expect(err).NotTo(HaveOccurred())
	return got
}

func secret(ns, name string) *corev1.Secret {
	GinkgoHelper()
	s := &corev1.Secret{}
	Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, s)).To(Succeed())
	return s
}

// limitedClient may read Secrets and SopsManifests and nothing else.
func limitedClient() client.Client {
	GinkgoHelper()
	const user = "limited"
	role := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: user}, Rules: []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}},
		{APIGroups: []string{"sops.maeshin.dev"}, Resources: []string{"sopsmanifests"}, Verbs: []string{"get", "list"}},
	}}
	Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, role))).To(Succeed())
	Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: user},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: user},
		Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}},
	}))).To(Succeed())
	impersonating := rest.CopyConfig(cfg)
	impersonating.Impersonate = rest.ImpersonationConfig{UserName: user}
	c, err := client.New(impersonating, client.Options{Scheme: k8sClient.Scheme()})
	Expect(err).NotTo(HaveOccurred())
	return c
}

// interfering acts as somebody else between what the operator reads and its first write of a target.
type interfering struct {
	client.Client
	beforeWrite func()
}

func (c *interfering) interfere() {
	if f := c.beforeWrite; f != nil {
		c.beforeWrite = nil
		f()
	}
}

func (c *interfering) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	c.interfere()
	return c.Client.Create(ctx, obj, opts...)
}

func (c *interfering) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
	c.interfere()
	return c.Client.Apply(ctx, obj, opts...)
}

// noDelete fails every delete.
type noDelete struct{ client.Client }

func (noDelete) Delete(context.Context, client.Object, ...client.DeleteOption) error {
	return errors.New("refused")
}

// sameObject serves example.com/v0 with the objects of v1, as an API server
// with both versions would.
type sameObject struct{ client.Client }

func (c *sameObject) Get(ctx context.Context, key client.ObjectKey, obj client.Object,
	opts ...client.GetOption) error {
	if u, ok := obj.(*unstructured.Unstructured); ok && u.GetAPIVersion() == "example.com/v0" {
		u.SetAPIVersion("example.com/v1")
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *interfering) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	c.interfere()
	return c.Client.Delete(ctx, obj, opts...)
}
