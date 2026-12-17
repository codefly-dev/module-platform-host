# Composition v2 migration

Composition v2 changes ownership, not application behavior. A consumer keeps its
composition descriptor, contribution sources, and generated lock. Codefly resolves
the exact `codefly/platform-host` release into its content-addressed cache and renders
the runnable module into a disposable projection.

From 0.4.0, replace `codefly/saas-starter` with `codefly/platform-host` and use the repository and signer in the release's
`module-trust.yaml`. The repository is `https://github.com/codefly-dev/module-platform-host`.
A redirect cannot change signed provenance. Keep the original trust record with
each historical release.

Consumers migrating from a copied host classify each existing divergence as
host-owned, product contribution, generated output, or blocked on a new generic
contract. The copied tree is removed only after the v1 and v2 projections produce
the same service catalog, endpoint graph, frontend inventory, permissions, settings,
fixtures, and runtime smoke results.

The `0.1.x` and `0.2.x` package lines support migration from Starter `0.0.32` and later. Earlier
copies must first update to a release the package line supports.

The v2 descriptor points directly at contribution sources; Platform Host does not
require adapter manifests around frontend directories, protobuf files, or
fixture YAML. The permission document retains its versioned permission schema:

```yaml
kind: composed-module
name: my-product
base:
  id: codefly/platform-host
  version: ">=0.4.0 <0.5.0"
contributions:
  frontend:
    - {path: frontend, export: productPlugin}
  settings:
    - {path: proto/product/settings/v1/settings.proto, message: product.settings.v1.Settings}
  permissions:
    - {path: permissions.codefly.yaml}
  fixtures:
    - {path: fixtures/local.yml}
```

Codefly hashes these declared inputs, copies the immutable host into a fresh
projection, and passes `.codefly/composition.input.json` to the package
generators. The generators stage source files, update the real npm install
graph, regenerate typed settings clients, and emit
`.codefly/composition.catalog.json`. Core rejects a catalog that omits or adds
inputs and resolves its claims against the Starter's base claims before the
projection can run. Fixture inputs ending in either `.yaml` or `.yml` are
normalized to selectable `fixtures/<name>.yaml` files in the projection.
