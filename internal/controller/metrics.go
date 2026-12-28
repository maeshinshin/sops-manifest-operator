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
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	sopsv1alpha1 "github.com/maeshinshin/sops-manifest-operator/api/v1alpha1"
)

var readyDesc = prometheus.NewDesc("sopsmanifest_ready",
	"1 if the Ready condition of the SopsManifest is True, 0 otherwise.",
	[]string{"namespace", "name", "reason"}, nil)

// readyCollector lists at scrape time, so that no series outlives its object or reason.
type readyCollector struct{ reader client.Reader }

// NewReadyCollector reports sopsmanifest_ready for every SopsManifest of reader.
func NewReadyCollector(reader client.Reader) prometheus.Collector { return readyCollector{reader} }

func (readyCollector) Describe(ch chan<- *prometheus.Desc) { ch <- readyDesc }

func (c readyCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	list := &sopsv1alpha1.SopsManifestList{}
	// The other metrics must still be served, so a failure only leaves these out.
	if err := c.reader.List(ctx, list); err != nil {
		logf.Log.Error(err, "Cannot list SopsManifests for the metrics")
		return
	}
	for _, sm := range list.Items {
		value, reason := 0.0, ""
		if ready := meta.FindStatusCondition(sm.Status.Conditions, sopsv1alpha1.ConditionReady); ready != nil {
			reason = ready.Reason
			if ready.Status == metav1.ConditionTrue {
				value = 1
			}
		}
		ch <- prometheus.MustNewConstMetric(readyDesc, prometheus.GaugeValue, value, sm.Namespace, sm.Name, reason)
	}
}
