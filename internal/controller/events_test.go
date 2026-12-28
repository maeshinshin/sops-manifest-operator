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
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	eventsv1 "k8s.io/api/events/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

var _ = Describe("Events", func() {
	var f *fixture
	BeforeEach(func() { f = newFixture() })

	It("records one event for every change of the Ready condition", func() {
		recorder := events.NewFakeRecorder(10)
		r := &SopsManifestReconciler{Client: k8sClient, Direct: k8sClient, Recorder: recorder}
		sm := f.create("w", widgetManifest(appName, oneHost))
		// next reconciles twice and returns what was recorded.
		next := func() (got []string) {
			for range 2 {
				_, _ = reconcileWith(r, sm)
			}
			for len(recorder.Events) > 0 {
				got = append(got, <-recorder.Events)
			}
			return got
		}
		key := secret(f.ns, keySecretName)
		Expect(k8sClient.Delete(ctx, key)).To(Succeed())
		Expect(next()).To(Equal([]string{
			"Warning KeyUnavailable the key Secret " + f.ns + "/age-key cannot be read"}))
		f.createKey()
		Expect(next()).To(Equal([]string{"Normal Applied the manifest is applied"}))
		f.update(sm, widgetManifest(appName, "two.example.com"))
		Expect(next()).To(BeEmpty(), "the status and reason did not change")
		f.update(sm,
			`{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"app","namespace":"elsewhere"}}`)
		Expect(next()).To(ConsistOf(HavePrefix("Warning InvalidManifest ")))
	})

	It("cuts a note to what the API server takes", func() {
		long := strings.Repeat("a", 1023) + "é"
		Expect(eventNote(long)).To(Equal(strings.Repeat("a", 1023)))
		Expect(eventNote("short")).To(Equal("short"))
	})

	It("writes the event to the API server with the message of the condition", func() {
		startManager(f.ns)
		sm := f.create("w", widgetManifest(appName, oneHost))
		Eventually(reasonOf(sm)).Should(Equal(sopsv1alpha1.ReasonApplied))
		Eventually(func(g Gomega) {
			list := &eventsv1.EventList{}
			g.Expect(k8sClient.List(ctx, list, client.InNamespace(f.ns))).To(Succeed())
			g.Expect(list.Items).To(HaveLen(1))
			e := list.Items[0]
			g.Expect(e.Regarding.Name).To(Equal("w"))
			g.Expect(e.Regarding.Kind).To(Equal("SopsManifest"))
			g.Expect([]string{e.Type, e.Reason}).To(Equal([]string{"Normal", "Applied"}))
			g.Expect(e.Note).To(Equal(
				meta.FindStatusCondition(sm.Status.Conditions, sopsv1alpha1.ConditionReady).Message))
		}).Should(Succeed())
	})
})
