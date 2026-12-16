# PNC Environment driver

Environment driver provides REST endpoints to create and destroy Openshift objects required for the "build environment" (a build in a pod).

A `/create` endpoint is a "pass-through" endpoint, it responds when all remote requests complete.
If any of the remote requests fail the response from the environment driver is an error response.
If the requests to Openshift are success the driver starts to monitor pod availability and makes a callback to the invoker when the pod is ready.

The pod gets created according to the template from the configuration. To optimize used resources it removes unnecessary containers from 
the spec before creation if they are present. If sidecar archival service is disabled it removes init container with name `sidecar-init`.
If the sidecar is disabled it removes container with name `sidecar`.

The `/complete` responds immediately, and the driver tries to destroy the environment (no guarantee). 
In case the "debug environment" is requested the endpoint returns when the debug is enabled.
   
The `/cancel` endpoint responds immediately, and the driver tries to destroy the environment (no guarantee).
In case of multiple driver instances the "sticky session" should be used to make the `/cancel` request hit the same node as the `/create` one to cancel the internal monitor.

## Tools

The Environment attribute `TOOLS_SOURCE` says where the tools of the builder pod come from:

- `TOOLS_SOURCE=IMAGE` or not set: all tools are baked in the image, the tool attributes below are ignored.
- `TOOLS_SOURCE=STORE`: the tool attributes below choose the tools:
  - a **store tool** (e.g. `JDK=21`) is copied from the tools store into the pod by the `setup-tools` init container,
  - an **image tool** (e.g. `GCC=15`) stays baked in the image; its Environment attribute only tells the build container which version is there, so the build can configure it.

The tool attributes and their tool names are mapped in `environment-driver.store-tool-names` and `image-tool-names`:

| Attribute | Tool     | Type  |
|-----------|----------|-------|
| `JDK`     | `java`   | store |
| `MAVEN`   | `maven`  | store |
| `GRADLE`  | `gradle` | store |
| `NODEJS`  | `nodejs` | store |
| `NPM`     | `npm`    | store |
| `YARN`    | `yarn`   | store |
| `SBT`     | `sbt`    | store |
| `ANT`     | `ant`    | store |
| `KOTLIN`  | `kotlin` | store |
| `GO`      | `golang` | store |
| `MX`      | `mx`     | store |
| `GCC`     | `gcc`    | image |

The Environment attribute of a store tool holds a comma-separated list of versions, the first is the default, e.g. `JDK=21,17`:

- `21` resolves to the highest `21.x` version in the store, and `latest` to the highest version overall.
- `=21.0.5` resolves only to exactly `21.0.5`, not to its updates such as `21.0.5+11`.
- A pre-release ranks below its release, so `21.0.1` is picked over `21.0.1-rc-1`.

The Environment attribute of an image tool holds exactly one version and is not checked against the store.

The store versions are listed in the `manifest.yaml` of the ConfigMap, e.g.:

```yaml
- name: java
  version: 21.0.5
```

The pod template needs an init container `setup-tools` that mounts the tools store PVC (`store-tools` at `/mnt/store-tools`), gets `STORE_TOOLS` and `STORE_TOOLS_DEFAULT` ENV variables, and fills the `/mnt/tools` mount. The build container mounts `/mnt/tools` too and gets `IMAGE_TOOLS` ENV variable. Without `TOOLS_SOURCE=STORE` the driver removes `setup-tools` and the `/mnt/tools` mounts.

Each of these ENV variables is a space-separated list of `name@version` in the requested order, e.g. `java@21.0.5 java@17.0.13 maven@3.9.9`; `STORE_TOOLS_DEFAULT` has the first requested version of each tool.
