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
	"fmt"
	"slices"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

var _ = Describe("Metrics", func() {
	It("has one sopsmanifest_ready series for each SopsManifest", func() {
		f := newFixture()
		registry := prometheus.NewPedanticRegistry()
		Expect(registry.Register(NewReadyCollector(k8sClient))).To(Succeed())
		// series lists those of the namespace of f.
		series := func() (out []string) {
			GinkgoHelper()
			families, err := registry.Gather()
			Expect(err).NotTo(HaveOccurred())
			for _, family := range families {
				Expect(family.GetName()).To(Equal("sopsmanifest_ready"))
				for _, m := range family.GetMetric() {
					labels := map[string]string{}
					for _, l := range m.GetLabel() {
						labels[l.GetName()] = l.GetValue()
					}
					Expect(labels).To(HaveLen(3))
					if labels["namespace"] == f.ns {
						out = append(out, fmt.Sprintf("%s %s %v", labels["name"], labels["reason"], m.GetGauge().GetValue()))
					}
				}
			}
			slices.Sort(out)
			return out
		}

		sm := f.create("w", widgetManifest(appName, oneHost))
		Expect(series()).To(Equal([]string{"w  0"}), "not reconciled yet")
		apply(sm)
		Expect(series()).To(Equal([]string{"w Applied 1"}))

		fetch(sm)
		meta.SetStatusCondition(&sm.Status.Conditions, metav1.Condition{Type: sopsv1alpha1.ConditionReady,
			Status: metav1.ConditionFalse, Reason: sopsv1alpha1.ReasonConflict, Message: "taken"})
		Expect(k8sClient.Status().Update(ctx, sm)).To(Succeed())
		Expect(series()).To(Equal([]string{"w Conflict 0"}))

		Expect(k8sClient.Delete(ctx, sm)).To(Succeed())
		_, err := reconcileWith(newReconciler(), sm)
		Expect(err).NotTo(HaveOccurred())
		Expect(series()).To(BeEmpty())
	})
})
