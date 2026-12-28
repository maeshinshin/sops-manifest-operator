# sops-manifest-operator

A Kubernetes operator with one kind, `SopsManifest`: a single manifest of any
kind you allow, encrypted with SOPS where it needs to be. The operator decrypts
it and applies it with server-side apply, so your GitOps tool can sync it from
Git like any other object.

```yaml
apiVersion: sops.maeshin.dev/v1alpha1
kind: SopsManifest
metadata:
  name: app
  namespace: demo
spec:
  decryption:
    age:
      keyRef: {namespace: sops-system, name: age-key, key: keys.txt}
manifest:
  apiVersion: gateway.networking.k8s.io/v1
  kind: HTTPRoute
  metadata:
    name: app
  spec:
    parentRefs:
      - name: example-gateway
    hostnames:
      - ENC[AES256_GCM,data:...]
sops:
  # written by the sops command
```

## Status

The API is `v1alpha1` and may change.

## Compared with other approaches

**SOPS operators for Secrets** turn an encrypted custom resource into a Secret.
This operator also handles other kinds, such as an HTTPRoute with a private
hostname. The price is that it can be granted write access to more than Secrets.

**KSOPS** decrypts while Argo CD renders the manifests. It needs no extra
operator or custom resource, and Argo CD can compare the decrypted values with
the cluster before a sync. In exchange, Argo CD holds the key and the decrypted
manifests, and has to be allowed to run exec plugins.

With `SopsManifest`, Argo CD never needs the key, and what it syncs stays
encrypted. The downside: **Argo CD shows only the encrypted manifest and the
`Ready` state** (see [Argo CD](#argo-cd)). There is no diff of decrypted values,
so a change to an encrypted field appears as one ciphertext replacing another.

## Install

Kubernetes 1.30 or newer and
[cert-manager](https://cert-manager.io/docs/installation/) are required.
cert-manager issues the certificate of the validating webhook.

```sh
helm install sops-manifest-operator \
  oci://ghcr.io/maeshinshin/charts/sops-manifest-operator --version 0.2.0 \
  --namespace sops-manifest-operator-system --create-namespace
```

To build from source instead, run `make docker-build docker-push IMG=<image>`
and `make helm-deploy IMG=<image>`. With Podman instead of Docker, add
`CONTAINER_TOOL=podman` to the first command.

The image and the chart are signed with [cosign](https://github.com/sigstore/cosign)
3 by the release workflow. To verify them:

```sh
for ref in \
  ghcr.io/maeshinshin/sops-manifest-operator:v0.2.0 \
  ghcr.io/maeshinshin/charts/sops-manifest-operator:0.2.0; do
  cosign verify "$ref" \
    --certificate-identity https://github.com/maeshinshin/sops-manifest-operator/.github/workflows/release.yml@refs/tags/v0.2.0 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
done
```

By default the operator can apply Secrets only. See
[Allowed kinds](#allowed-kinds).

## Create a key

With [age](https://github.com/FiloSottile/age):

```sh
age-keygen -o keys.txt
kubectl create namespace sops-system
kubectl create secret generic age-key -n sops-system --from-file=keys.txt
```

`age-keygen` prints the public key (the recipient). `-pq` asks for a
post-quantum key; which kind is the default depends on the age version. Where
it is post-quantum, `-pq=false` makes an ordinary key. Post-quantum recipients
need sops 3.12.0 or newer. Keep `keys.txt` out of Git and keep a copy somewhere
safe.

## Encrypt a manifest

`.sops.yaml` at the root of your repository:

```yaml
creation_rules:
  - path_regex: \.sops\.yaml$
    age: age1examplereplacewithyourrecipient
    encrypted_regex: ^(data|stringData|hostnames|dnsNames)$
    mac_only_encrypted: true
```

`encrypted_regex` matches field names at any depth. Add the fields you want
hidden, but never `apiVersion`, `kind`, `metadata` or `name`: the operator and
the webhook have to read what the target is. `mac_only_encrypted` lets `sops`
itself still open a file after you edit a plaintext field by hand.

Comments in the file do not reach the cluster. sops' encrypted comments are not
supported.

Write the `SopsManifest` in plaintext, for example `db.sops.yaml`:

```yaml
apiVersion: sops.maeshin.dev/v1alpha1
kind: SopsManifest
metadata:
  name: db
  namespace: demo
spec:
  decryption:
    age:
      keyRef: {namespace: sops-system, name: age-key, key: keys.txt}
manifest:
  apiVersion: v1
  kind: Secret
  metadata:
    name: db
  stringData:
    password: example-password
```

Then encrypt it and commit the result:

```sh
sops encrypt -i db.sops.yaml
```

The namespace has to exist before your GitOps tool, or you, apply the file:

```sh
kubectl create namespace demo
kubectl apply -f db.sops.yaml
```

`config/samples/` holds encrypted examples of a Secret and an HTTPRoute, with a
key that is public and for those samples only.

## Use PGP instead

Make a key, and give the key Secret its private key. `gpg` asks for a
passphrase, which may be empty:

```sh
gpg --quick-gen-key sops@example.com default default never
gpg --export-secret-keys --armor <fingerprint> > key.asc
kubectl create namespace sops-system
read -rs PASSPHRASE
kubectl create secret generic pgp-key -n sops-system --from-file=key.asc \
  --from-literal=passphrase="$PASSPHRASE"
```

In `.sops.yaml`, use `pgp:` with the fingerprint in place of `age:`:

```yaml
creation_rules:
  - path_regex: \.sops\.yaml$
    pgp: <fingerprint>
    encrypted_regex: ^(data|stringData|hostnames|dnsNames)$
    mac_only_encrypted: true
```

And in the `SopsManifest`, leaving `passphraseRef` out for a key without a
passphrase:

```yaml
spec:
  decryption:
    pgp:
      keyRef: {namespace: sops-system, name: pgp-key, key: key.asc}
      passphraseRef: {namespace: sops-system, name: pgp-key, key: passphrase}
```

## Fields

| Field | Meaning |
|---|---|
| `spec.decryption.age.keyRef` | Secret key holding age identities, one per line. |
| `spec.decryption.pgp.keyRef` | Secret key holding armored PGP private keys. |
| `spec.decryption.pgp.passphraseRef` | Secret key holding their one passphrase. Optional. |
| `spec.deletionPolicy` | `Delete` (also when unset) or `Retain`: what happens to the target when it is no longer wanted. |
| `spec.adopt` | `true` allows taking over an existing object that nothing manages. |
| `manifest` | The object to apply. `apiVersion`, `kind` and `metadata.name` are plaintext. `metadata.namespace` is empty or that of the `SopsManifest`. |
| `sops` | Metadata written by the `sops` command. |
| `status.conditions` | One condition, `Ready`. |
| `status.observedGeneration` | Generation the condition was set for. |
| `status.target` | `apiVersion`, `kind`, `namespace` and `name` of the current target. It is recorded before it is first applied. |
| `status.previousTargets` | Old targets that the operator still has to let go of: delete, or with `Retain` leave. |

Set exactly one of `age` and `pgp`. A `keyRef` or `passphraseRef` has `name`,
`key` and an optional `namespace`, which defaults to that of the
`SopsManifest`. The operator may be limited in which namespaces it takes keys
from: see [Key namespaces](#key-namespaces).

## Behaviour

- The target is applied again every 5 minutes, so hand edits and deletions are
  undone. Only the fields in `manifest` are owned. Field conflicts are forced.
  Other fields are left alone, except when
  [an existing object is taken over](#existing-objects).
- A Secret's `stringData` is applied as `data`.
- When the target changes (another kind or name), the new one is applied first
  and the old one is then handled by `deletionPolicy`. Until that has happened,
  the old one is listed in `status.previousTargets`.
- A failure is tried again after at most 5 minutes. A changed `SopsManifest` or
  key Secret is handled at once. A changed label or annotation is not a reason
  to try again.

### Ownership and deletion

A target has no owner reference.

- With `Delete`, the `SopsManifest` holds the finalizer
  `sops.maeshin.dev/target`, and the operator deletes the target itself. It does
  not need the key for that.
- With `Retain`, there is no finalizer, and the object stays.
- If you change `Retain` to `Delete` and delete the `SopsManifest` before the
  operator has seen the change, the object stays.
- An object that has since got a controller owner reference or the Argo CD
  tracking annotation is not deleted, whatever `deletionPolicy` says; the
  operator only takes its label off.

To take over a leftover object again, set `adopt: true`. Deleting the
`SopsManifest` of an adopted object deletes the object, unless `Retain` is set.

### Existing objects

| State of the object | Result |
|---|---|
| Applied by this `SopsManifest` | Updated. |
| Unmanaged, `adopt: true` | Taken over. |
| Unmanaged, no `adopt` | Left alone, `Conflict`. |
| Owned by another controller or a living `SopsManifest`, or tracked by Argo CD | Left alone, `Conflict`, even with `adopt`. |

A `manifest` that itself has a controller owner reference or the Argo CD
tracking annotation is refused as `InvalidManifest`.

"Tracked by Argo CD" means it has the `argocd.argoproj.io/tracking-id`
annotation. An object whose `SopsManifest` no longer exists counts as
unmanaged.

**Taking over an object can remove fields from it.** The operator also takes over
the fields that were set with `kubectl create`, `kubectl apply` or `kubectl edit`,
or by an earlier `SopsManifest`, and **removes those that are not in
`manifest`**. Put everything you want to keep into `manifest` first. For
example, if a Secret made with `kubectl create secret` has the keys `a` and `b`
and `manifest` has only `a`, the key `b` is deleted.

## Rights

### Author

The webhook checks that whoever creates or updates a `SopsManifest` could have
done the same by hand. Besides the right to write the `SopsManifest`, the
author needs:

- `get` on every Secret named in `spec.decryption`;
- `create`, `patch` and `delete` on the target (`delete` is not needed with
  `Retain`);
- on an update without `Retain`, `delete` on every other object listed in
  `status.target` and `status.previousTargets`.

With a GitOps tool the author is the tool's ServiceAccount, not the person who
pushed, and that account often has broad rights. Then `allowedResources` and
access to the repository are the real limits.

Some things follow from the operator doing the work:

- RBAC kinds and `SopsManifest` itself are refused as targets, because their own
  checks would look at the rights of the operator instead of the author's.
- A kind that the API server does not know is refused when the `SopsManifest` is
  created.
- Rights are checked when a `SopsManifest` is created or changed. Taking them
  away later does not stop the operator from applying it again.
- Admission policies and other webhooks see the operator as the user, not the
  author.
- Whoever may delete a `SopsManifest` may thereby delete its target.
- All of this depends on the webhook. Do not install the chart with
  `webhook.enabled: false` where authors are not trusted with everything the
  operator may do.

### Allowed kinds

The operator's own RBAC is the allow-list. The chart value `allowedResources`
grants `get`, `create`, `patch` and `delete` on each entry in the whole
cluster:

```yaml
allowedResources:
  - apiGroups: [""]
    resources: [secrets]
  - apiGroups: [gateway.networking.k8s.io]
    resources: [httproutes]
```

Your list replaces the default, so keep `secrets` if you still want them. An
empty list allows nothing.

The `HTTPRoute` at the top of this page needs the list above. Save it as
`values.yaml` and upgrade:

```sh
helm upgrade sops-manifest-operator \
  oci://ghcr.io/maeshinshin/charts/sops-manifest-operator --version 0.2.0 \
  --namespace sops-manifest-operator-system \
  --reset-then-reuse-values -f values.yaml
```

Do not upgrade with `--reuse-values`: it keeps the old chart's values, the image
among them. Use `--reset-then-reuse-values` or a values file.

Before you remove a kind from the list, deal with its `SopsManifest`s as for
[uninstalling](#uninstall). Otherwise the operator may no longer delete their
targets, and they stay in deletion.

**Every kind you add widens what the operator can do**, and so what anyone who
gets hold of its ServiceAccount can do. Kinds that run code or grant rights
(Deployments, Pods, RoleBindings and the like) widen it the most.

Independently of this list, the operator reads Secrets to fetch keys, in every
namespace unless [`keyNamespaces`](#key-namespaces) is set, and its leader
election Role covers Leases and Events in its own namespace.

Admission policies still apply, since everything goes through the API server.

### Key namespaces

By default a `keyRef` or `passphraseRef` may name a Secret in any namespace. The
chart value `keyNamespaces` (the manager's `--key-namespaces`, comma-separated)
limits that:

```yaml
keyNamespaces: [sops-system]
```

- An omitted `namespace` means that of the `SopsManifest`, which then has to be
  in the list.
- The chart replaces the right to read every Secret for keys with a Role in each
  listed namespace, so those namespaces must exist and stay. The operator
  watches Secrets in them only.
- If a listed namespace is deleted, the running manager stays up, but after its
  next restart it cannot watch the Secrets there: it reconciles nothing, gives
  up after two minutes and restarts, again and again. The webhook answers only
  in between those restarts, so creating or changing any `SopsManifest` fails
  part of the time, for longer as Kubernetes delays the restarts. To get out,
  take the namespace off the list, or create it again, and run `helm upgrade`.
- A reference elsewhere is refused on create and on a change of
  `spec.decryption`. An existing `SopsManifest` with one gets `KeyUnavailable`.
  It can still be deleted together with its target, or be switched to `Retain`
  first to keep the target.
- **This does not take away what `allowedResources` grants.** While it lists
  `secrets`, as it does by default, the operator may still `get` any Secret, and
  may write them. Leave `secrets` out for RBAC without a cluster-wide rule on
  Secrets.

The kustomize install keeps the cluster-wide rule; only the flag applies there.

## Status reasons

| Reason | Meaning |
|---|---|
| `Applied` | `Ready=True`. |
| `KeyUnavailable` | A key Secret or its key is missing, the key material cannot be used, or the Secret is outside [the key namespaces](#key-namespaces). |
| `DecryptFailed` | No key opens the file, or a value was edited, moved or left in plaintext. |
| `InvalidManifest` | The result is not a usable manifest: missing name, other namespace, a value still encrypted, a controller owner reference, the Argo CD tracking annotation. |
| `NotPermitted` | The API server forbids it: usually the kind is not in `allowedResources`. |
| `Conflict` | The object exists and belongs to someone else, or needs `adopt: true`. |
| `ApplyFailed` | The API server refused it for another reason, or no longer knows the kind. |

Messages name the reason and at most a field path. Text from the API server is
left out, because it can quote decrypted values.

## Events and metrics

The operator records an Event on a `SopsManifest` when its `Ready` condition
changes status or reason: `Warning` for a failure, `Normal` for `Applied`. The
text is the message of the condition.

```sh
kubectl describe sopsmanifest <name> -n <namespace>
```

The metrics endpoint has the gauge `sopsmanifest_ready`, one series for each
`SopsManifest`, with the labels `namespace`, `name` and `reason`. It is `1` when
`Ready` is `True` and `0` otherwise. `reason` is empty until the first
reconcile.

The chart's `ServiceMonitor` (`prometheus.enabled`) does not set `honorLabels`.
Prometheus therefore stores the namespace of the `SopsManifest` as
`exported_namespace`, and `namespace` is that of the operator. An alert, for
example on one that stays not ready:

```yaml
- alert: SopsManifestNotReady
  expr: sopsmanifest_ready == 0
  for: 15m
  annotations:
    summary: "SopsManifest {{ $labels.exported_namespace }}/{{ $labels.name }}: {{ $labels.reason }}"
```

## Uninstall

Delete the `SopsManifest`s first, while the operator is running. This deletes
their targets.

To keep the targets, set `deletionPolicy: Retain` on each one, wait until the
finalizer is gone, which means this prints nothing, and then delete it:

```sh
kubectl get sopsmanifest <name> -n <namespace> -o jsonpath='{.metadata.finalizers}'
```

With a GitOps tool, push and sync the change to `Retain` before you remove the
file. **Both in one commit delete the object**: the tool never applies the
`Retain`.

When none with a finalizer is left:

```sh
kubectl get sopsmanifests -A
helm uninstall sops-manifest-operator -n sops-manifest-operator-system
```

If you uninstall first, a deleted `SopsManifest` that has the finalizer stays in
deletion, and so does its namespace. To get out, install the operator again, or
remove the finalizer by hand. Removing it by hand leaves the objects in the
cluster:

```sh
kubectl patch sopsmanifest <name> -n <namespace> --type merge \
  -p '{"metadata":{"finalizers":null}}'
```

The CRD stays after `helm uninstall`. **Deleting the CRD deletes every
`SopsManifest`, and with `Delete` its target too.** Without the operator, that
deletion waits in the same way. Installing again finishes it, but that first
`helm install` fails: run `helm uninstall` and `helm install` once more.

## Rotate a key

With age:

1. Add a new identity to `keys.txt`, keeping the old one, and update the key
   Secret:

   ```sh
   age-keygen >> keys.txt
   kubectl create secret generic age-key -n sops-system --from-file=keys.txt \
     --dry-run=client -o yaml | kubectl replace -f -
   ```

2. Put the new recipient in place of the old one in `.sops.yaml`. Then run both
   commands on every file, and push:

   ```sh
   export SOPS_AGE_KEY_FILE=keys.txt
   sops updatekeys <file>
   sops rotate -i <file>
   ```

   `updatekeys` changes who can open the file, but keeps the data key that the
   values are encrypted with. Somebody with the old key could still read values
   written later. `rotate` makes a new data key. You need the private keys
   locally: the old one for `updatekeys`, the new one for `rotate`.

3. When every `SopsManifest` is `Ready` for its new generation, remove the old
   identity from `keys.txt` and run the `kubectl` command of step 1 again.

With PGP, the steps are the same:

1. Make the new key with the same passphrase as the old one, add it to
   `key.asc` and update the key Secret. `PASSPHRASE` is set as
   [above](#use-pgp-instead); leave that flag out for keys without one:

   ```sh
   gpg --quick-gen-key sops-new@example.com default default never
   gpg --export-secret-keys --armor <new-fingerprint> >> key.asc
   kubectl create secret generic pgp-key -n sops-system --from-file=key.asc \
     --from-literal=passphrase="$PASSPHRASE" \
     --dry-run=client -o yaml | kubectl replace -f -
   ```

2. Put the new fingerprint in place of the old one in `.sops.yaml`. Then run
   on every file, and push:

   ```sh
   sops updatekeys <file>
   sops rotate -i <file>
   ```

3. When every `SopsManifest` is `Ready` for its new generation, write `key.asc`
   again with the new key only and run the `kubectl` command of step 1 again:

   ```sh
   gpg --export-secret-keys --armor <new-fingerprint> > key.asc
   ```

The operator watches key Secrets and decrypts again when one changes.

Rotation does not protect what is already in your Git history. **Change every
value that the old key could read at its source**, for example by issuing a new
password, if that key may have leaked.

## Keys

| Supported | Refused or unsupported |
|---|---|
| age `AGE-SECRET-KEY-1...` | age plugin keys (`AGE-PLUGIN-...`), which run external programs |
| age post-quantum `AGE-SECRET-KEY-PQ-1...` | SSH keys |
| PGP, with or without passphrase | Cloud KMS, Vault |
| | files with more than one key group (Shamir) |

For PGP, the key Secret may hold several keys, as one export of several
fingerprints or as several exports one after the other.

## What is and is not detected

The path of a value is the names of the keys above it. Positions in a list are
not part of it.

Detected:

- an encrypted value that was edited;
- an encrypted value moved or copied to another path;
- plaintext in a field that should be encrypted.

**Not** detected:

- a removed field;
- an added or edited plaintext field;
- reordering inside one list;
- an encrypted value moved or copied between list elements with the same path;
- an encrypted value replaced by an empty string;
- a changed type label (string, int, float, bool).

The reason is that the MAC over the whole file is not compared. The API server
does not keep the order of object keys, and the MAC depends on it, so intact
files would fail. Which fields "should be encrypted" is read from the `sops`
block of the file, which is itself not protected.

A MAC would not stop someone who can write to your repository anyway: **anyone
with the public key can create a valid file.** Write access to the repository
is the real protection.

## Argo CD

### What Argo CD shows

The target has no owner reference, so it is not in the application's resource
tree. Argo CD shows the encrypted manifest and the `Ready` state only.

The exception is a project with
[orphaned resource monitoring](https://argo-cd.readthedocs.io/en/stable/user-guide/orphaned-resources/)
(`orphanedResources`): it lists the target, and Argo CD masks only the values of
Secrets. Anyone who can read an object in the cluster sees its values.

### Health

To let Argo CD show the state of a `SopsManifest`, save this as
`argocd-health.yaml`:

```yaml
data:
  resource.customizations.health.sops.maeshin.dev_SopsManifest: |
    local hs = {status = "Progressing", message = "Waiting for the operator"}
    if obj.status == nil or obj.status.observedGeneration ~= obj.metadata.generation then
      return hs
    end
    for _, condition in ipairs(obj.status.conditions or {}) do
      if condition.type == "Ready" then
        if condition.status == "True" then
          hs.status = "Healthy"
        elseif condition.status == "False" then
          hs.status = "Degraded"
        end
        hs.message = condition.reason .. ": " .. condition.message
      end
    end
    return hs
```

Then add it to the `argocd-cm` ConfigMap:

```sh
kubectl -n argocd patch cm argocd-cm --type merge --patch-file argocd-health.yaml
```

### Move an object into a SopsManifest

These steps move an object that Argo CD already manages, without pruning it.

1. In Git, add the annotation
   [`argocd.argoproj.io/sync-options: Prune=false`](https://argo-cd.readthedocs.io/en/stable/user-guide/sync-options/#no-prune-resources)
   to the object. Sync, and check that the live object has it.
2. In one commit, replace the object in Git by a `SopsManifest` with
   `adopt: true`. Its `manifest` must hold every key and field you want to keep:
   those that were set with `kubectl create`, `apply` or `edit` and are not in it
   are [removed](#existing-objects). Sync. Argo CD does not prune the old object,
   and reports the application as `OutOfSync`. The `SopsManifest` reports
   `Conflict`.
3. Remove the
   [tracking annotation](https://argo-cd.readthedocs.io/en/stable/user-guide/resource_tracking/)
   from the live object:

   ```sh
   kubectl annotate <kind> <name> -n <namespace> argocd.argoproj.io/tracking-id-
   ```

   The operator takes the object over within 5 minutes. If your Argo CD tracks
   by label, remove the tracking label (`app.kubernetes.io/instance` by default)
   instead. The `sync-options` annotation stays; you can remove it the same way.

Fields that Argo CD set are not taken over: one that you later remove from the
`manifest` may stay on the object.

## Development

`make help` lists the targets. After changing anything under `config/`, run
`make chart` (needs `kubebuilder`) and commit the result. The end-to-end tests
(`make test-e2e`) need Docker, Kind and `sops`.

## License

Apache-2.0. See [LICENSE](LICENSE). The licences of the linked modules, and
where to get the source of those under MPL-2.0, are in
[THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES), which the image holds in
`/licenses/`.
