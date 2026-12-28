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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

// recorder keeps the SubjectAccessReviews that pass through the webhook's client.
type recorder struct {
	mu   sync.Mutex
	seen []authzv1.SubjectAccessReviewSpec
}

var reviews = &recorder{}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (r *recorder) wrap(next http.RoundTripper) http.RoundTripper {
	return roundTripper(func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/subjectaccessreviews") && req.Body != nil {
			body, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, err
			}
			req.Body = io.NopCloser(bytes.NewReader(body))
			review := &authzv1.SubjectAccessReview{}
			if err := json.Unmarshal(body, review); err != nil {
				return nil, err
			}
			r.mu.Lock()
			r.seen = append(r.seen, review.Spec)
			r.mu.Unlock()
		}
		return next.RoundTrip(req)
	})
}

func (r *recorder) of(user string) []authzv1.SubjectAccessReviewSpec {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []authzv1.SubjectAccessReviewSpec
	for _, s := range r.seen {
		if s.User == user {
			out = append(out, s)
		}
	}
	return out
}

const authors = "authors"

var _ = Describe("SopsManifest Webhook", func() {
	var (
		ns, user string
		serial   int
		as       client.Client
	)

	rule := func(group, resource string, verbs []string, names ...string) rbacv1.PolicyRule {
		return rbacv1.PolicyRule{APIGroups: []string{group}, Resources: []string{resource}, Verbs: verbs, ResourceNames: names}
	}
	verbs := func(v ...string) []string { return v }
	all := verbs("get", "create", "patch", "delete")

	// allowed asks the API server's authorizer, so that specs do not race the RBAC informers.
	allowed := func(namespace string, r rbacv1.PolicyRule) {
		name := ""
		if len(r.ResourceNames) > 0 {
			name = r.ResourceNames[0]
		}
		Eventually(func(g Gomega) {
			for _, verb := range r.Verbs {
				review := &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{
					User: user,
					ResourceAttributes: &authzv1.ResourceAttributes{
						Namespace: namespace, Verb: verb, Group: r.APIGroups[0], Resource: r.Resources[0], Name: name,
					},
				}}
				g.Expect(k8sClient.Create(ctx, review)).To(Succeed())
				g.Expect(review.Status.Allowed).To(BeTrue(), "%s %s", verb, r.Resources[0])
			}
		}).Should(Succeed())
	}

	grant := func(namespace string, rules ...rbacv1.PolicyRule) {
		serial++
		name := fmt.Sprintf("%s-%d", user, serial)
		subjects := []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: user}}
		if namespace == "" {
			Expect(k8sClient.Create(ctx, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}, Rules: rules})).To(Succeed())
			Expect(k8sClient.Create(ctx, &rbacv1.ClusterRoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: name}, Subjects: subjects,
				RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name},
			})).To(Succeed())
		} else {
			Expect(k8sClient.Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}, Rules: rules})).To(Succeed())
			Expect(k8sClient.Create(ctx, &rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}, Subjects: subjects,
				RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name},
			})).To(Succeed())
		}
		for _, r := range rules {
			allowed(namespace, r)
		}
	}

	impersonate := func(u rest.ImpersonationConfig) client.Client {
		c := rest.CopyConfig(cfg)
		c.Impersonate = u
		out, err := client.New(c, client.Options{Scheme: scheme.Scheme})
		Expect(err).NotTo(HaveOccurred())
		return out
	}

	newNamespace := func() string {
		n := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "hook-"}}
		Expect(k8sClient.Create(ctx, n)).To(Succeed())
		return n.Name
	}

	BeforeEach(func() {
		ns = newNamespace()
		user = "user-" + ns
		as = impersonate(rest.ImpersonationConfig{UserName: user, Groups: []string{authors}})
		grant(ns, rule("sops.maeshin.dev", "sopsmanifests", verbs("get", "create", "update", "patch", "delete")),
			rule("sops.maeshin.dev", "sopsmanifests/status", verbs("get", "update", "patch")))
	})

	manifestOf := func(apiVersion, kind, name string) string {
		return fmt.Sprintf(`{"apiVersion":%q,"kind":%q,"metadata":{"name":%q}}`, apiVersion, kind, name)
	}
	sm := func(manifest string) *sopsv1alpha1.SopsManifest {
		return &sopsv1alpha1.SopsManifest{
			ObjectMeta: metav1.ObjectMeta{Name: "sm", Namespace: ns},
			Spec: sopsv1alpha1.SopsManifestSpec{Decryption: sopsv1alpha1.DecryptionSource{
				Age: &sopsv1alpha1.AgeSource{KeyRef: sopsv1alpha1.SecretKeySelector{Name: "key", Key: "keys.txt"}},
			}},
			Manifest: runtime.RawExtension{Raw: []byte(manifest)},
			Sops:     apiextensionsv1.JSON{Raw: []byte(`{"version":"3"}`)},
		}
	}
	configMap := func(name string) *sopsv1alpha1.SopsManifest { return sm(manifestOf("v1", "ConfigMap", name)) }
	keyRule := func() rbacv1.PolicyRule { return rule("", "secrets", verbs("get"), "key") }
	cmRule := func(v []string, names ...string) rbacv1.PolicyRule { return rule("", "configmaps", v, names...) }

	denied := func(err error, message string) {
		GinkgoHelper()
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(ContainSubstring(message))
	}

	// existing stores a SopsManifest as the admin, with an optional status.target.
	existing := func(m *sopsv1alpha1.SopsManifest, target *sopsv1alpha1.TargetReference) *sopsv1alpha1.SopsManifest {
		Expect(k8sClient.Create(ctx, m)).To(Succeed())
		if target != nil {
			m.Status.Target = target
			Expect(k8sClient.Status().Update(ctx, m)).To(Succeed())
		}
		return m
	}
	cmTarget := func(name string) *sopsv1alpha1.TargetReference {
		return &sopsv1alpha1.TargetReference{APIVersion: "v1", Kind: "ConfigMap", Namespace: ns, Name: name}
	}
	retarget := func(m *sopsv1alpha1.SopsManifest) {
		m.Manifest.Raw = []byte(manifestOf("v1", "ConfigMap", "new"))
	}

	Context("on create", func() {
		It("admits an author who has every right", func() {
			grant(ns, keyRule(), cmRule(all, "web"))
			Expect(as.Create(ctx, configMap("web"))).To(Succeed())
			Expect(reviews.of(user)).To(HaveLen(4))
		})

		It("refuses an author who can not get the key Secret", func() {
			grant(ns, cmRule(all))
			denied(as.Create(ctx, configMap("web")), fmt.Sprintf(`you need permission to get secrets "key" in namespace %q`, ns))
		})

		It("checks the key Secret in the namespace keyRef names", func() {
			other := newNamespace()
			grant(ns, keyRule(), cmRule(all))
			m := configMap("web")
			m.Spec.Decryption.Age.KeyRef.Namespace = &other
			denied(as.Create(ctx, m), fmt.Sprintf(`you need permission to get secrets "key" in namespace %q`, other))
		})

		It("checks the passphrase Secret as well as the PGP key", func() {
			grant(ns, keyRule(), cmRule(all))
			m := configMap("web")
			m.Spec.Decryption = sopsv1alpha1.DecryptionSource{PGP: &sopsv1alpha1.PGPSource{
				KeyRef:        sopsv1alpha1.SecretKeySelector{Name: "key", Key: "private.asc"},
				PassphraseRef: &sopsv1alpha1.SecretKeySelector{Name: "passphrase", Key: "value"},
			}}
			denied(as.Create(ctx, m), `you need permission to get secrets "passphrase"`)
		})

		DescribeTable("refuses an author who lacks one right on the target",
			func(missing string, have []string) {
				grant(ns, keyRule(), cmRule(have))
				denied(as.Create(ctx, configMap("web")),
					fmt.Sprintf(`you need permission to %s configmaps "web" in namespace %q`, missing, ns))
			},
			Entry("create", "create", []string{"patch", "delete"}),
			Entry("patch", "patch", []string{"create", "delete"}),
			Entry("delete", "delete", []string{"create", "patch"}),
		)

		It("does not ask for delete when the policy is Retain", func() {
			grant(ns, keyRule(), cmRule(verbs("create", "patch")))
			m := configMap("web")
			m.Spec.DeletionPolicy = sopsv1alpha1.DeletionPolicyRetain
			Expect(as.Create(ctx, m)).To(Succeed())
		})

		It("honors resourceNames on create as server-side apply by hand does", func() {
			grant(ns, keyRule(), cmRule(verbs("create", "patch", "delete"), "web"))
			byHand := func(name string) error {
				o := &unstructured.Unstructured{}
				o.SetAPIVersion("v1")
				o.SetKind("ConfigMap")
				o.SetNamespace(ns)
				o.SetName(name)
				return as.Apply(ctx, client.ApplyConfigurationFromUnstructured(o), client.FieldOwner("hand"))
			}
			Expect(byHand("web")).To(Succeed())
			Expect(byHand("other")).NotTo(Succeed())
			Expect(as.Create(ctx, configMap("web"))).To(Succeed())
			m := configMap("other")
			m.Name = "sm-other"
			denied(as.Create(ctx, m), `you need permission to create configmaps "other"`)
		})

		It("reviews a cluster-scoped kind without a namespace", func() {
			priority := manifestOf("scheduling.k8s.io/v1", "PriorityClass", "web")
			pcRule := rule("scheduling.k8s.io", "priorityclasses", all)
			grant(ns, keyRule(), pcRule)
			err := as.Create(ctx, sm(priority))
			denied(err, `you need permission to create priorityclasses.scheduling.k8s.io "web"`)
			Expect(err.Error()).NotTo(ContainSubstring("in namespace"))
			grant("", pcRule)
			Expect(as.Create(ctx, sm(priority))).To(Succeed())
		})

		It("refuses a kind the API server does not know", func() {
			grant(ns, keyRule())
			denied(as.Create(ctx, sm(manifestOf("example.com/v1", "Gone", "web"))), `unknown kind: apiVersion "example.com/v1", kind "Gone"`)
		})

		DescribeTable("refuses an identity that is encrypted or missing",
			func(manifest, message string) {
				grant(ns, keyRule(), cmRule(all))
				denied(as.Create(ctx, sm(manifest)), message)
			},
			Entry("encrypted apiVersion", manifestOf("ENC[x]", "ConfigMap", "web"), "manifest.apiVersion must not be encrypted"),
			Entry("encrypted kind", manifestOf("v1", "ENC[x]", "web"), "manifest.kind"),
			Entry("encrypted name", manifestOf("v1", "ConfigMap", "ENC[x]"), "manifest.metadata.name must not be encrypted"),
			Entry("missing apiVersion", `{"kind":"ConfigMap","metadata":{"name":"web"}}`, "apiVersion"),
			Entry("missing kind", `{"apiVersion":"v1","metadata":{"name":"web"}}`, "kind"),
			Entry("missing name", `{"apiVersion":"v1","kind":"ConfigMap"}`, "manifest.metadata.name is required"),
			Entry("foreign namespace", `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"web","namespace":"kube-system"}}`,
				"manifest.metadata.namespace must be empty"),
		)

		// encoding/json folds U+212A to k and U+017F to s; the API server does not.
		DescribeTable("ignores keys that only case folding would read as the identity",
			func(manifest, message string) {
				grant(ns, keyRule(), cmRule(all))
				denied(as.Create(ctx, sm(manifest)), message)
			},
			Entry("kind", "{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"\u212aind\":\"ConfigMap\",\"metadata\":{\"name\":\"web\"}}",
				"create secrets"),
			Entry("apiVersion", "{\"apiVersion\":\"apps/v1\",\"apiVer\u017fion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"web\"}}",
				"unknown kind"),
		)

		// The API server would check the operator, not the author, when these are applied.
		DescribeTable("refuses kinds whose own checks would run as the operator",
			func(apiVersion, kind string) {
				grant("", rule("*", "*", verbs("*")))
				denied(as.Create(ctx, sm(manifestOf(apiVersion, kind, "web"))), "is not supported as a target")
			},
			Entry("RoleBinding", "rbac.authorization.k8s.io/v1", "RoleBinding"),
			Entry("ClusterRole", "rbac.authorization.k8s.io/v1", "ClusterRole"),
			Entry("SopsManifest", "sops.maeshin.dev/v1alpha1", "SopsManifest"),
		)

		It("sends the user, UID, groups and extra of the request", func() {
			grant(ns, keyRule(), cmRule(all))
			full := impersonate(rest.ImpersonationConfig{
				UserName: user, UID: "uid-1", Groups: []string{authors, "second"},
				Extra: map[string][]string{"example.com/scope": {"a", "b"}},
			})
			Expect(full.Create(ctx, configMap("web"))).To(Succeed())
			seen := reviews.of(user)
			Expect(seen).NotTo(BeEmpty())
			for _, s := range seen {
				Expect(s.UID).To(Equal("uid-1"))
				Expect(s.Groups).To(ContainElements(authors, "second"))
				Expect(s.Extra).To(HaveKeyWithValue("example.com/scope", authzv1.ExtraValue{"a", "b"}))
			}
		})
	})

	Context("on update", func() {
		It("makes no review when spec, manifest and sops are unchanged", func() {
			m := existing(configMap("web"), nil)
			m.Labels = map[string]string{"a": "b"}
			m.Finalizers = []string{"sops.maeshin.dev/target"}
			Expect(as.Update(ctx, m)).To(Succeed())
			m.Finalizers = nil
			Expect(as.Update(ctx, m)).To(Succeed())
			Expect(reviews.of(user)).To(BeEmpty())
		})

		It("is not asked about the status subresource", func() {
			m := existing(configMap("web"), nil)
			m.Status.Target = cmTarget("elsewhere")
			Expect(as.Status().Update(ctx, m)).To(Succeed())
			Expect(reviews.of(user)).To(BeEmpty())
		})

		DescribeTable("repeats the create checks when the content changes",
			func(change func(*sopsv1alpha1.SopsManifest)) {
				m := existing(configMap("web"), cmTarget("web"))
				change(m)
				denied(as.Update(ctx, m), "you need permission to")
			},
			Entry("spec", func(m *sopsv1alpha1.SopsManifest) { m.Spec.Adopt = true }),
			Entry("manifest", func(m *sopsv1alpha1.SopsManifest) {
				m.Manifest.Raw = []byte(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"web"},"data":{"a":"b"}}`)
			}),
			Entry("sops", func(m *sopsv1alpha1.SopsManifest) { m.Sops.Raw = []byte(`{"version":"4"}`) }),
		)

		It("needs delete on the old target when the target changes", func() {
			grant(ns, keyRule(), cmRule(all, "new"), cmRule(verbs("create", "patch"), "old"))
			m := existing(configMap("old"), cmTarget("old"))
			retarget(m)
			denied(as.Update(ctx, m), fmt.Sprintf(`you need permission to delete configmaps "old" in namespace %q`, ns))
			grant(ns, cmRule(verbs("delete"), "old"))
			Expect(as.Update(ctx, m)).To(Succeed())
		})

		It("goes by status.target, not by the old manifest", func() {
			grant(ns, keyRule(), cmRule(all, "new"), cmRule(all, "old"))
			m := existing(configMap("old"), cmTarget("applied"))
			retarget(m)
			denied(as.Update(ctx, m), `you need permission to delete configmaps "applied"`)
		})

		pending := func(m *sopsv1alpha1.SopsManifest, names ...string) *sopsv1alpha1.SopsManifest {
			for _, name := range names {
				m.Status.PreviousTargets = append(m.Status.PreviousTargets, *cmTarget(name))
			}
			Expect(k8sClient.Status().Update(ctx, m)).To(Succeed())
			return m
		}

		It("needs delete on every previous target that is still held", func() {
			grant(ns, keyRule(), cmRule(all, "new"), cmRule(all, "old"), cmRule(all, "older"))
			m := pending(existing(configMap("old"), cmTarget("old")), "older", "oldest", "new")
			retarget(m)
			denied(as.Update(ctx, m), `you need permission to delete configmaps "oldest"`)
			grant(ns, cmRule(verbs("delete"), "oldest"))
			Expect(as.Update(ctx, m)).To(Succeed())
		})

		It("needs delete on previous targets when Retain becomes Delete", func() {
			grant(ns, keyRule(), cmRule(all, "web"), cmRule(verbs("create", "patch"), "old"))
			m := configMap("web")
			m.Spec.DeletionPolicy = sopsv1alpha1.DeletionPolicyRetain
			m = pending(existing(m, cmTarget("web")), "old")
			m.Spec.DeletionPolicy = sopsv1alpha1.DeletionPolicyDelete
			denied(as.Update(ctx, m), `you need permission to delete configmaps "old"`)
		})

		It("needs delete on the target when Retain becomes Delete", func() {
			grant(ns, keyRule(), cmRule(verbs("create", "patch"), "web"))
			m := configMap("web")
			m.Spec.DeletionPolicy = sopsv1alpha1.DeletionPolicyRetain
			m = existing(m, cmTarget("web"))
			m.Spec.DeletionPolicy = sopsv1alpha1.DeletionPolicyDelete
			denied(as.Update(ctx, m), `you need permission to delete configmaps "web"`)
		})

		It("needs delete on the old target when target and Retain to Delete change together", func() {
			grant(ns, keyRule(), cmRule(all, "new"))
			m := configMap("old")
			m.Spec.DeletionPolicy = sopsv1alpha1.DeletionPolicyRetain
			m = existing(m, cmTarget("old"))
			m.Spec.DeletionPolicy = ""
			retarget(m)
			denied(as.Update(ctx, m), `you need permission to delete configmaps "old"`)
		})

		It("does not ask about the old target when the new policy is Retain", func() {
			grant(ns, keyRule(), cmRule(verbs("create", "patch"), "new"))
			m := existing(configMap("old"), cmTarget("old"))
			m.Spec.DeletionPolicy = sopsv1alpha1.DeletionPolicyRetain
			retarget(m)
			Expect(as.Update(ctx, m)).To(Succeed())
		})

		It("has no old target to check while status.target is empty", func() {
			grant(ns, keyRule(), cmRule(all, "new"))
			m := existing(configMap("old"), nil)
			retarget(m)
			Expect(as.Update(ctx, m)).To(Succeed())
		})

		It("has nothing to delete when the kind of status.target no longer exists", func() {
			grant(ns, keyRule(), cmRule(all, "new"))
			gone := &sopsv1alpha1.TargetReference{APIVersion: "example.com/v1", Kind: "Gone", Namespace: ns, Name: "old"}
			m := existing(configMap("old"), gone)
			retarget(m)
			Expect(as.Update(ctx, m)).To(Succeed())
		})

		It("finds the old target's kind when only its version is gone", func() {
			grant(ns, keyRule(), cmRule(all, "new"))
			old := cmTarget("old")
			old.APIVersion = "v0"
			m := existing(configMap("old"), old)
			retarget(m)
			denied(as.Update(ctx, m), `you need permission to delete configmaps "old"`)
		})
	})

	Context("with key namespaces", func() {
		// narrow sets the setting for the webhook server of this suite.
		narrow := func(namespaces ...string) {
			validator.KeyNamespaces = namespaces
			DeferCleanup(func() { validator.KeyNamespaces = nil })
		}
		elsewhere := func(m *sopsv1alpha1.SopsManifest) *sopsv1alpha1.SopsManifest {
			namespace := "other"
			m.Spec.Decryption.Age.KeyRef.Namespace = &namespace
			return m
		}
		const refusal = "--key-namespaces (chart value keyNamespaces) does not list namespace "

		It("refuses on create a key outside of them", func() {
			narrow("sops-system")
			denied(k8sClient.Create(ctx, elsewhere(configMap("a"))), refusal+`"other"`)
		})

		It("counts an omitted namespace as that of the SopsManifest", func() {
			narrow("sops-system")
			denied(k8sClient.Create(ctx, configMap("a")), refusal+fmt.Sprintf("%q", ns))
			narrow(ns)
			Expect(k8sClient.Create(ctx, configMap("a"))).To(Succeed())
		})

		It("refuses a passphrase Secret outside of them", func() {
			narrow(ns)
			other := "other"
			m := configMap("a")
			name := m.Spec.Decryption.Age.KeyRef.Name
			m.Spec.Decryption = sopsv1alpha1.DecryptionSource{PGP: &sopsv1alpha1.PGPSource{
				KeyRef:        sopsv1alpha1.SecretKeySelector{Name: name, Key: "key.asc"},
				PassphraseRef: &sopsv1alpha1.SecretKeySelector{Namespace: &other, Name: name, Key: "passphrase"},
			}}
			denied(k8sClient.Create(ctx, m), refusal+`"other"`)
		})

		It("admits a switch to Retain while the key is forbidden", func() {
			m := existing(elsewhere(configMap("a")), nil)
			narrow("sops-system")
			m.Spec.DeletionPolicy = sopsv1alpha1.DeletionPolicyRetain
			Expect(k8sClient.Update(ctx, m)).To(Succeed())
		})

		It("refuses an update that changes spec.decryption to a forbidden key", func() {
			m := existing(elsewhere(configMap("a")), nil)
			narrow("sops-system")
			m.Spec.Decryption.Age.KeyRef.Name = "another"
			denied(k8sClient.Update(ctx, m), refusal+`"other"`)
		})

		It("never blocks writes that leave spec alone, nor the deletion", func() {
			m := elsewhere(configMap("a"))
			m.Finalizers = []string{"sops.maeshin.dev/target"}
			existing(m, nil)
			narrow("sops-system")
			m.Labels = map[string]string{"a": "b"}
			Expect(k8sClient.Update(ctx, m)).To(Succeed())
			m.Status.ObservedGeneration = 1
			Expect(k8sClient.Status().Update(ctx, m)).To(Succeed())
			Expect(k8sClient.Delete(ctx, m)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
			m.Finalizers = nil
			Expect(k8sClient.Update(ctx, m)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(MatchError(ContainSubstring("not found")))
		})
	})

	Context("on delete", func() {
		It("always admits", func() {
			m := existing(configMap("web"), cmTarget("web"))
			Expect(as.Delete(ctx, m)).To(Succeed())
			Expect(reviews.of(user)).To(BeEmpty())
		})
	})

	Context("when a check can not be made", func() {
		unreachable := func() client.Client {
			broken := rest.CopyConfig(cfg)
			broken.Host = "https://127.0.0.1:1"
			c, err := client.New(broken, client.Options{Scheme: scheme.Scheme})
			Expect(err).NotTo(HaveOccurred())
			return c
		}
		validate := func(v *SopsManifestCustomValidator) error {
			_, err := v.ValidateCreate(admission.NewContextWithRequest(ctx, admission.Request{}), configMap("web"))
			return err
		}

		It("refuses if the review fails", func() {
			v := &SopsManifestCustomValidator{Client: unreachable(), Mapper: k8sClient.RESTMapper()}
			denied(validate(v), "checking permission to get secrets")
		})

		It("refuses if the mapper fails", func() {
			// The key review is answered and allowed; only the lookup of the kind fails.
			allow := rest.CopyConfig(cfg)
			allow.ContentType = runtime.ContentTypeJSON
			allow.Wrap(func(http.RoundTripper) http.RoundTripper {
				return roundTripper(func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusCreated,
						Header:     http.Header{"Content-Type": {runtime.ContentTypeJSON}},
						Body: io.NopCloser(strings.NewReader(
							`{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","status":{"allowed":true}}`)),
					}, nil
				})
			})
			c, err := client.New(allow, client.Options{Scheme: scheme.Scheme, Mapper: k8sClient.RESTMapper()})
			Expect(err).NotTo(HaveOccurred())
			v := &SopsManifestCustomValidator{Client: c, Mapper: unreachable().RESTMapper()}
			denied(validate(v), `looking up apiVersion "v1", kind "ConfigMap"`)
		})
	})

	It("compares content as JSON without losing large integers", func() {
		raw := func(s string) []byte { return []byte(s) }
		Expect(sameJSON(raw(`{"a":1,"b":2}`), raw(`{ "b": 2, "a": 1 }`))).To(BeTrue())
		Expect(sameJSON(raw(`{"a":9007199254740993}`), raw(`{"a":9007199254740992}`))).To(BeFalse())
		Expect(sameJSON(raw(`{`), raw(`{`))).To(BeFalse())
	})
})
