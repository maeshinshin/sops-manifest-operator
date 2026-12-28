//go:build e2e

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

package e2e

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"filippo.io/age"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/maeshinshin/sops-manifest-operator/test/utils"
)

// Not the operator's namespace: its leader election Role grants ConfigMaps there.
const testNamespace = "sopsmanifest-e2e"

func kubectl(args ...string) (string, error) {
	return utils.Run(exec.Command("kubectl", args...))
}

// sops runs the sops CLI with the .sops.yaml of dir and the identities in identity.
func sops(dir string, identity *age.X25519Identity, args ...string) {
	GinkgoHelper()
	cmd := exec.Command("sops", append([]string{"--config", filepath.Join(dir, ".sops.yaml")}, args...)...)
	cmd.Env = append(os.Environ(), "SOPS_AGE_KEY="+identity.String())
	out, err := cmd.CombinedOutput()
	Expect(err).NotTo(HaveOccurred(), string(out))
}

func writeSopsConfig(dir string, recipient *age.X25519Identity) {
	GinkgoHelper()
	config := fmt.Sprintf(`creation_rules:
  - age: %s
    encrypted_regex: ^(data|stringData|hostnames)$
    mac_only_encrypted: true
`, recipient.Recipient())
	Expect(os.WriteFile(filepath.Join(dir, ".sops.yaml"), []byte(config), 0o600)).To(Succeed())
}

func newIdentity() *age.X25519Identity {
	GinkgoHelper()
	identity, err := age.GenerateX25519Identity()
	Expect(err).NotTo(HaveOccurred())
	return identity
}

// applyKey writes the key Secret name with one identity per line.
func applyKey(dir, name string, identities ...*age.X25519Identity) {
	GinkgoHelper()
	applyKeyIn(testNamespace, dir, name, identities...)
}

func applyKeyIn(namespace, dir, name string, identities ...*age.X25519Identity) {
	GinkgoHelper()
	var lines strings.Builder
	for _, identity := range identities {
		lines.WriteString(identity.String() + "\n")
	}
	secret, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]string{"name": name, "namespace": namespace},
		"stringData": map[string]string{"keys.txt": lines.String()},
	})
	Expect(err).NotTo(HaveOccurred())
	file := filepath.Join(dir, name+".json")
	Expect(os.WriteFile(file, secret, 0o600)).To(Succeed())
	_, err = kubectl("apply", "--server-side", "-f", file)
	Expect(err).NotTo(HaveOccurred())
}

// writeManifest writes a SopsManifest around object, encrypted to identity.
func writeManifest(dir, name, key string, identity *age.X25519Identity, object string) string {
	GinkgoHelper()
	return writeManifestIn(testNamespace, dir, name, "name: "+key, identity, object)
}

// writeManifestIn takes what keyRef holds besides the key.
func writeManifestIn(namespace, dir, name, keyRef string, identity *age.X25519Identity, object string) string {
	GinkgoHelper()
	content := fmt.Sprintf(`apiVersion: sops.maeshin.dev/v1alpha1
kind: SopsManifest
metadata:
  name: %s
  namespace: %s
spec:
  decryption:
    age:
      keyRef:
        %s
        key: keys.txt
manifest:
  %s
`, name, namespace, strings.ReplaceAll(keyRef, "\n", "\n        "), strings.ReplaceAll(strings.TrimSpace(object), "\n", "\n  "))
	file := filepath.Join(dir, name+".yaml")
	Expect(os.WriteFile(file, []byte(content), 0o600)).To(Succeed())
	sops(dir, identity, "encrypt", "-i", file)
	return file
}

func apply(file string) {
	GinkgoHelper()
	Eventually(func() error {
		_, err := kubectl("apply", "-f", file)
		return err
	}).Should(Succeed())
}

// expectReady waits until the current generation has this Ready status and reason.
func expectReady(name, status, reason string) {
	GinkgoHelper()
	expectReadyIn(testNamespace, name, status, reason)
}

func expectReadyIn(namespace, name, status, reason string) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		out, err := kubectl("get", "sopsmanifest", name, "-n", namespace, "-o",
			`jsonpath={.metadata.generation} {.status.observedGeneration} `+
				`{.status.conditions[?(@.type=="Ready")].status} {.status.conditions[?(@.type=="Ready")].reason}`)
		g.Expect(err).NotTo(HaveOccurred())
		fields := strings.Fields(out)
		g.Expect(fields).To(HaveLen(4))
		g.Expect(fields[1]).To(Equal(fields[0]), "observedGeneration")
		g.Expect(fields[2:]).To(Equal([]string{status, reason}))
	}).Should(Succeed())
}

func expectSecretValue(name, key, value string) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		out, err := kubectl("get", "secret", name, "-n", testNamespace, "-o", "jsonpath={.data."+key+"}")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(out).To(Equal(base64.StdEncoding.EncodeToString([]byte(value))))
	}).Should(Succeed())
}

func secretObject(name string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Secret
metadata:
  name: %s
stringData:
  password: example-password`, name)
}

// sopsManifestSpecs runs inside the Describe that deploys the operator from the chart.
func sopsManifestSpecs() {
	Context("SopsManifest", Ordered, func() {
		var dir string
		var identity *age.X25519Identity

		BeforeAll(func() {
			dir = GinkgoT().TempDir()
			identity = newIdentity()
			writeSopsConfig(dir, identity)

			_, err := kubectl("create", "ns", testNamespace)
			Expect(err).NotTo(HaveOccurred())
			_, err = kubectl("apply", "-f", "test/e2e/testdata/widget-crd.yaml")
			Expect(err).NotTo(HaveOccurred())
			_, err = kubectl("wait", "--for=condition=Established", "crd/widgets.e2e.example.com")
			Expect(err).NotTo(HaveOccurred())
			applyKey(dir, "age-key", identity)
		})

		AfterAll(func() {
			// The operator is still running here, so finalizers are handled.
			_, _ = kubectl("delete", "ns", testNamespace)
			_, _ = kubectl("delete", "-f", "test/e2e/testdata/widget-crd.yaml")
		})

		AfterEach(func() {
			if CurrentSpecReport().Failed() {
				out, _ := kubectl("get", "sopsmanifests", "-n", testNamespace, "-o", "yaml")
				_, _ = fmt.Fprintf(GinkgoWriter, "SopsManifests:\n%s", out)
			}
		})

		It("applies a Secret", func() {
			apply(writeManifest(dir, "secret", "age-key", identity, secretObject("secret")))
			expectReady("secret", "True", "Applied")
			expectSecretValue("secret", "password", "example-password")
			By("seeing the Event, which the operator's RBAC has to allow")
			Eventually(func() (string, error) {
				return kubectl("get", "events.events.k8s.io", "-n", testNamespace,
					"-o", `jsonpath={range .items[*]}{.regarding.name} {.reason}{"\n"}{end}`)
			}).Should(ContainSubstring("secret Applied"))
		})

		It("applies a custom resource with encrypted hostnames", func() {
			apply(writeManifest(dir, "widget", "age-key", identity, `apiVersion: e2e.example.com/v1
kind: Widget
metadata:
  name: widget
spec:
  hostnames:
    - app.example.com`))
			expectReady("widget", "True", "Applied")
			out, err := kubectl("get", "widget", "widget", "-n", testNamespace, "-o", "jsonpath={.spec.hostnames[0]}")
			Expect(err).NotTo(HaveOccurred())
			Expect(out).To(Equal("app.example.com"))
		})

		It("keeps working through a key rotation", func() {
			oldKey, newKey := identity, newIdentity()
			applyKey(dir, "rotated-key", oldKey)
			file := writeManifest(dir, "rotated", "rotated-key", oldKey, secretObject("rotated"))
			apply(file)
			expectReady("rotated", "True", "Applied")

			By("adding the new identity and re-encrypting the file to it")
			applyKey(dir, "rotated-key", oldKey, newKey)
			rotation := GinkgoT().TempDir()
			writeSopsConfig(rotation, newKey)
			sops(rotation, oldKey, "updatekeys", "-y", file)
			apply(file)
			expectReady("rotated", "True", "Applied")

			By("removing the old identity")
			// Targets are not watched: the Secret comes back because the key changed.
			_, err := kubectl("delete", "secret", "rotated", "-n", testNamespace)
			Expect(err).NotTo(HaveOccurred())
			applyKey(dir, "rotated-key", newKey)
			expectSecretValue("rotated", "password", "example-password")
			expectReady("rotated", "True", "Applied")
		})

		It("refuses a SopsManifest from an author without rights on the target", func() {
			const author = "e2e-author"
			for _, args := range [][]string{
				{"role", "author", "--verb=get,create", "--resource=sopsmanifests.sops.maeshin.dev"},
				{"role", "key-reader", "--verb=get", "--resource=secrets", "--resource-name=age-key"},
				{"rolebinding", "author", "--role=author", "--user=" + author},
				{"rolebinding", "key-reader", "--role=key-reader", "--user=" + author},
			} {
				_, err := kubectl(append([]string{"create", "-n", testNamespace}, args...)...)
				Expect(err).NotTo(HaveOccurred())
			}
			file := writeManifest(dir, "refused", "age-key", identity, secretObject("refused"))
			// The output, not the error: the error quotes it, with every quote escaped.
			Eventually(func() string {
				out, _ := kubectl("create", "-f", file, "--as="+author)
				return out
			}).Should(ContainSubstring(`you need permission to create secrets "refused"`))
		})

		It("deletes the Secret with its SopsManifest, without an ownerReference on it", func() {
			apply(writeManifest(dir, "removed", "age-key", identity, secretObject("removed")))
			expectReady("removed", "True", "Applied")
			out, err := kubectl("get", "secret", "removed", "-n", testNamespace,
				"-o", "jsonpath={.metadata.ownerReferences}")
			Expect(err).NotTo(HaveOccurred())
			Expect(out).To(BeEmpty())

			_, err = kubectl("delete", "sopsmanifest", "removed", "-n", testNamespace, "--timeout=2m")
			Expect(err).NotTo(HaveOccurred())
			_, err = kubectl("get", "secret", "removed", "-n", testNamespace)
			Expect(err).To(MatchError(ContainSubstring("NotFound")))
		})

		It("refuses a kind outside allowedResources", func() {
			apply(writeManifest(dir, "not-allowed", "age-key", identity, `apiVersion: v1
kind: ConfigMap
metadata:
  name: not-allowed
data:
  setting: example`))
			expectReady("not-allowed", "False", "NotPermitted")
			_, err := kubectl("get", "configmap", "not-allowed", "-n", testNamespace)
			Expect(err).To(MatchError(ContainSubstring("NotFound")))
		})
	})
}
