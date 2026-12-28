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
	"errors"
	"fmt"
	"slices"
	"strings"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/json"
)

// ConditionReady is the only condition of a SopsManifest. Its reason tells failures apart.
const ConditionReady = "Ready"

// Reasons of the Ready condition.
const (
	ReasonApplied         = "Applied"
	ReasonKeyUnavailable  = "KeyUnavailable"
	ReasonDecryptFailed   = "DecryptFailed"
	ReasonInvalidManifest = "InvalidManifest"
	ReasonNotPermitted    = "NotPermitted"
	ReasonConflict        = "Conflict"
	ReasonApplyFailed     = "ApplyFailed"
)

// DeletionPolicy says what happens to the target when it is no longer wanted.
// +kubebuilder:validation:Enum=Delete;Retain
type DeletionPolicy string

const (
	// DeletionPolicyDelete removes the target. An empty policy means the same.
	DeletionPolicyDelete DeletionPolicy = "Delete"
	// DeletionPolicyRetain leaves the target in place.
	DeletionPolicyRetain DeletionPolicy = "Retain"
)

// SecretKeySelector points at one key of a Secret.
type SecretKeySelector struct {
	// name of the Secret
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`

	// namespace of the Secret. Unset means the namespace of the SopsManifest.
	// +kubebuilder:validation:MinLength=1
	// +optional
	Namespace *string `json:"namespace,omitempty"`

	// key inside the Secret's data
	// +kubebuilder:validation:MinLength=1
	// +required
	Key string `json:"key"`
}

// AgeSource reads age identities.
type AgeSource struct {
	// keyRef points at an identities file: one AGE-SECRET-KEY-... per line.
	// Several identities may be listed, which is how keys are rotated.
	// +required
	KeyRef SecretKeySelector `json:"keyRef"`
}

// PGPSource reads a PGP private key.
type PGPSource struct {
	// keyRef points at an armored private key.
	// +required
	KeyRef SecretKeySelector `json:"keyRef"`

	// passphraseRef points at the passphrase of the private key, if it has one.
	// +optional
	PassphraseRef *SecretKeySelector `json:"passphraseRef,omitempty"`
}

// DecryptionSource names the key to decrypt with.
// +kubebuilder:validation:ExactlyOneOf=age;pgp
type DecryptionSource struct {
	// age decrypts with age identities.
	// +optional
	Age *AgeSource `json:"age,omitempty"`

	// pgp decrypts with a PGP private key.
	// +optional
	PGP *PGPSource `json:"pgp,omitempty"`
}

// SopsManifestSpec says how to decrypt the manifest and how to treat its target.
type SopsManifestSpec struct {
	// decryption names the key to decrypt with.
	// +required
	Decryption DecryptionSource `json:"decryption"`

	// deletionPolicy says whether the target is deleted with the SopsManifest (Delete)
	// or left in place (Retain). Unset means Delete.
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`

	// adopt allows taking over an existing object that nothing else manages.
	// Unset means that such an object is left alone and reported as a conflict.
	// +optional
	Adopt bool `json:"adopt,omitempty"`
}

// TargetReference identifies the object a SopsManifest applies.
type TargetReference struct {
	// apiVersion of the target
	// +required
	APIVersion string `json:"apiVersion"`

	// kind of the target
	// +required
	Kind string `json:"kind"`

	// namespace of the target. Empty for a cluster-scoped target.
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// name of the target
	// +required
	Name string `json:"name"`
}

// SopsManifestStatus is the observed state of a SopsManifest. It never holds decrypted values.
type SopsManifestStatus struct {
	// observedGeneration is the generation the conditions were set for.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// conditions holds the Ready condition.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// target is the current target. It is recorded before it is first applied, so it
	// may name an object that has not been applied yet.
	// +optional
	Target *TargetReference `json:"target,omitempty"`

	// previousTargets are targets no longer wanted that the operator has not yet
	// deleted, or with Retain let go of. An entry goes once that has happened.
	// +listType=atomic
	// +optional
	PreviousTargets []TargetReference `json:"previousTargets,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Target Kind",type=string,JSONPath=`.status.target.kind`
// +kubebuilder:printcolumn:name="Target Name",type=string,JSONPath=`.status.target.name`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SopsManifest holds one manifest encrypted with SOPS. The operator decrypts and applies it.
type SopsManifest struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec says how to decrypt the manifest and how to treat its target.
	// +required
	Spec SopsManifestSpec `json:"spec"`

	// manifest is the object to apply. Its apiVersion, kind and metadata.name stay in plaintext.
	// +kubebuilder:validation:EmbeddedResource
	// +kubebuilder:pruning:PreserveUnknownFields
	// +required
	Manifest runtime.RawExtension `json:"manifest"`

	// sops is the metadata that the sops command writes.
	// +kubebuilder:validation:Type=object
	// +kubebuilder:pruning:PreserveUnknownFields
	// +required
	Sops apiextensionsv1.JSON `json:"sops"`

	// status defines the observed state of SopsManifest
	// +optional
	Status SopsManifestStatus `json:"status,omitzero"`
}

// RefusedKey says why the Secret ref is outside keyNamespaces, the setting of the
// operator, or returns "" if it may be read. No keyNamespaces means every namespace.
func RefusedKey(ref types.NamespacedName, keyNamespaces []string) string {
	if len(keyNamespaces) == 0 || slices.Contains(keyNamespaces, ref.Namespace) {
		return ""
	}
	return fmt.Sprintf("the key Secret %s is not read: the operator's setting --key-namespaces "+
		"(chart value keyNamespaces) does not list namespace %q", ref, ref.Namespace)
}

// KeyRefs lists the Secrets this SopsManifest reads.
func (m *SopsManifest) KeyRefs() []types.NamespacedName {
	var refs []types.NamespacedName
	add := func(s *SecretKeySelector) {
		ref := types.NamespacedName{Namespace: m.Namespace, Name: s.Name}
		if s.Namespace != nil {
			ref.Namespace = *s.Namespace
		}
		refs = append(refs, ref)
	}
	if age := m.Spec.Decryption.Age; age != nil {
		add(&age.KeyRef)
	}
	if pgp := m.Spec.Decryption.PGP; pgp != nil {
		add(&pgp.KeyRef)
		if pgp.PassphraseRef != nil {
			add(pgp.PassphraseRef)
		}
	}
	return refs
}

// TargetReference reads the identity of the target from the encrypted manifest.
// The namespace is always that of the SopsManifest: whoever knows that the kind
// is cluster-scoped has to clear it.
func (m *SopsManifest) TargetReference() (TargetReference, error) {
	var object struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
	}
	// Not encoding/json, which ignores the case of keys and could read another kind than the API server.
	if err := json.Unmarshal(m.Manifest.Raw, &object); err != nil {
		return TargetReference{}, errors.New("manifest: apiVersion, kind, metadata.name and metadata.namespace must be strings")
	}
	for _, field := range []struct{ path, value string }{
		{"manifest.apiVersion", object.APIVersion},
		{"manifest.kind", object.Kind},
		{"manifest.metadata.name", object.Metadata.Name},
	} {
		if field.value == "" {
			return TargetReference{}, errors.New(field.path + " is required")
		}
		if strings.HasPrefix(field.value, "ENC[") {
			return TargetReference{}, errors.New(field.path + " must not be encrypted")
		}
	}
	if ns := object.Metadata.Namespace; ns != "" && ns != m.Namespace {
		return TargetReference{}, errors.New("manifest.metadata.namespace must be empty or the namespace of the SopsManifest")
	}
	return TargetReference{
		APIVersion: object.APIVersion,
		Kind:       object.Kind,
		Namespace:  m.Namespace,
		Name:       object.Metadata.Name,
	}, nil
}

// +kubebuilder:object:root=true

// SopsManifestList contains a list of SopsManifest
type SopsManifestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []SopsManifest `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &SopsManifest{}, &SopsManifestList{})
		return nil
	})
}
