# Changelog

## v0.2.0

Works with the values and the `SopsManifest`s of v0.1.0 as they are.

- The chart value `keyNamespaces` (flag `--key-namespaces`) limits the namespaces that keys may come from. Empty, the default, means every namespace, as before.
- An Event on the `SopsManifest` when its `Ready` condition changes status or reason. The manager needs `create` and `patch` on `events.k8s.io` Events.
- The metric `sopsmanifest_ready`, with the labels `namespace`, `name` and `reason`.
- go-jose and cel-go are updated to releases without known vulnerabilities.

## v0.1.0

First release.

- A `SopsManifest` holds one manifest of any kind you allow, encrypted with SOPS where it needs to be; the operator decrypts it and applies it with server-side apply.
- Keys are age (including post-quantum) or PGP, read from Secrets.
- A validating webhook lets authors create only what they could create by hand; `allowedResources` limits what the operator can apply (Secrets only by default).
- Existing objects are taken over only with `spec.adopt`; `spec.deletionPolicy` decides whether targets are deleted or kept.
- Install with the Helm chart `oci://ghcr.io/maeshinshin/charts/sops-manifest-operator`; images are linux/amd64 and linux/arm64. Kubernetes 1.30 or newer and cert-manager are required.
- The API is `sops.maeshin.dev/v1alpha1` and may change.
