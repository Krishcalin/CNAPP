"""Provider plugins: one per cloud (docs/MULTICLOUD_ROADMAP.md §4.1).

Depends on engine/ and store/. Only hub/ depends on providers/, and no provider imports
another -- enforced by tests/test_layering.py.

Flat and prefix-unique (aws_plugin, azure_*, gcp_*, oracle_*, ali_*, k8s_*), because
tests/_layout.py resolves a module by its basename across every layer. A provider's
official SDK may be imported only by that provider's own modules here (D15,
docs/DECISIONS.md), never by engine/, hub/ or store/.
"""
