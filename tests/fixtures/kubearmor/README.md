# KubeArmor policy CRD (vendored for tests)

`KubeArmorPolicy.yaml` is KubeArmor's own CustomResourceDefinition for `KubeArmorPolicy`,
copied unchanged so `tests/test_k8s_kubearmor.py` can validate every policy MonitorCloud
proposes against the real schema, offline.

- Source: the KubeArmor repository, `deployments/CRD/KubeArmorPolicy.yaml`, branch `main`,
  last changed by commit `536a827491005f4c502998dd979fc4d34511aa8a`.
- Retrieved: 2026-11-23.
- SHA-256: `8670bf6ff60912a50ed214c6039fef3be85165d79b1f4c29fcecb9808620bac5`.
- Licence: Apache License 2.0, "Authors of KubeArmor". The licence text is `LICENSE` in
  this directory.

Nothing in `engine/`, `hub/` or `providers/` reads this file. To refresh it, copy the
file again, update the commit and hash above, and run the tests.
