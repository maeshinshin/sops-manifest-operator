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
	"os/exec"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/maeshinshin/sops-manifest-operator/test/utils"
)

const (
	// keysNamespace is the one in testdata/key-namespaces-values.yaml.
	keysNamespace = "sopsmanifest-keys"
	// narrowNamespace holds the SopsManifests and is not listed.
	narrowNamespace = "sopsmanifest-narrow"
)

const narrowConfigMap = `apiVersion: v1
kind: ConfigMap
metadata:
  name: narrow
data:
  setting: example`

// keyNamespaceSpecs upgrades the running install to one with keyNamespaces, so
// that the operator has to do with the RBAC the chart then grants.
func keyNamespaceSpecs() {
	Context("with keyNamespaces", Ordered, func() {
		const listedKey = "namespace: " + keysNamespace + "\nname: age-key"
		var dir string

		BeforeAll(func() {
			dir = GinkgoT().TempDir()
			identity := newIdentity()
			writeSopsConfig(dir, identity)
			for _, ns := range []string{keysNamespace, narrowNamespace} {
				_, err := kubectl("create", "ns", ns)
				Expect(err).NotTo(HaveOccurred())
				applyKeyIn(ns, dir, "age-key", identity)
			}
			apply(writeManifestIn(narrowNamespace, dir, "narrow", listedKey, identity, narrowConfigMap))
			// ConfigMaps are not allowed yet: Applied later is the doing of the new manager.
			expectReadyIn(narrowNamespace, "narrow", "False", "NotPermitted")

			By("upgrading to keyNamespaces")
			_, err := utils.Run(exec.Command("make", "helm-deploy", "IMG="+managerImage,
				"HELM_EXTRA_ARGS=--values test/e2e/testdata/key-namespaces-values.yaml"))
			Expect(err).NotTo(HaveOccurred())
			// The old pod reads every key: go on only once it is gone.
			Eventually(func(g Gomega) {
				out, err := kubectl("get", "pods", "-n", namespace, "-l", "control-plane=controller-manager",
					"-o", "jsonpath={.items[*].status.containerStatuses[0].ready}")
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(out).To(Equal("true"))
			}).Should(Succeed())
		})

		AfterAll(func() {
			_, _ = kubectl("delete", "ns", narrowNamespace)
			_, _ = kubectl("delete", "ns", keysNamespace)
		})

		It("applies with a key from the listed namespace", func() {
			expectReadyIn(narrowNamespace, "narrow", "True", "Applied")
		})

		It("reconciles when the key Secret there changes", func() {
			// The resync is slower than the Eventually: only the watch is in time.
			applyKeyIn(keysNamespace, dir, "age-key", newIdentity())
			expectReadyIn(narrowNamespace, "narrow", "False", "DecryptFailed")
		})

		It("refuses a key from another namespace", func() {
			identity := newIdentity()
			writeSopsConfig(dir, identity)
			file := writeManifestIn(narrowNamespace, dir, "refused", "name: age-key", identity, narrowConfigMap)
			Eventually(func() string {
				out, _ := kubectl("create", "-f", file)
				return out
			}).Should(ContainSubstring("does not list namespace"))
		})

		It("may list Secrets in the listed namespace only", func() {
			canList := func(where ...string) string {
				// The error: "no" comes with a failing exit code.
				out, _ := kubectl(append([]string{"auth", "can-i", "list", "secrets",
					"--as=system:serviceaccount:" + namespace + ":" + serviceAccountName}, where...)...)
				return strings.TrimSpace(out)
			}
			Expect(canList("-A")).To(Equal("no"))
			Expect(canList("-n", keysNamespace)).To(Equal("yes"))
		})
	})
}
