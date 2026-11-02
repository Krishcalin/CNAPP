"""The estate job's performance budget, measured the way the worker runs it (Platform
slice of docs/MULTICLOUD_ROADMAP.md: "a performance budget on a 1M-node synthetic estate").

``build`` stores a synthetic AWS estate in a SQLite hub file exactly as the hub stores
scans — one payload per account through ``BackendResultStore``, so the graphs land as rows.
``measure`` is run in a FRESH process (``python tests/_estate_bench.py <db>``): it opens the
file as a worker would, computes the estate from the rows, and reports the time and that
process's own peak memory. Measuring in the test's process would charge the generator's
copy of the estate to the job.
"""
from __future__ import annotations

import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)


def peak_mb() -> float:
    """This process's peak resident memory, in MB."""
    if sys.platform == "win32":
        import ctypes
        import ctypes.wintypes as wt

        class PMC(ctypes.Structure):
            _fields_ = [("cb", wt.DWORD), ("PageFaultCount", wt.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t)]
        k32, psapi = ctypes.WinDLL("kernel32"), ctypes.WinDLL("psapi")
        k32.GetCurrentProcess.restype = wt.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wt.HANDLE, ctypes.POINTER(PMC), wt.DWORD]
        pmc = PMC()
        pmc.cb = ctypes.sizeof(PMC)
        psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb)
        return pmc.PeakWorkingSetSize / 2 ** 20
    import resource
    kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return kb / 1024 if sys.platform != "darwin" else kb / 2 ** 20


def _service(path: str):
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import BackendResultStore, PlatformService
    reg = AccountRegistry.open(path)
    return reg, PlatformService(
        registry=reg, results=BackendResultStore(reg._be), hub_role_arn="a",
        cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
        secret_reader=lambda r: "x", clock=lambda: 5000)


def build(path: str, *, seed: int, accounts: int, planted: int, decoys: int) -> dict:
    """Store the estate; return what the AWS view must find, and the estate's size."""
    import _synthetic_estate as SE
    est = SE.generate(seed, accounts=accounts, planted=planted, decoys=decoys,
                      shapes=SE.AWS_SHAPES)
    parts = SE.split_by_account(est)
    reg, svc = _service(path)
    t = time.time()
    for acct, gd in parts.items():
        reg.upsert_account(acct, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
        reg.set_onboarding_status(acct, "active", 1000)
        svc.results.put(acct, {"account": acct, "graph_full": gd, "attack_paths": [],
                               "finding_catalog": [], "results": []})
    stored = time.time() - t
    reg.close()
    cross = sorted(list(p) for p in est.planted
                   if len({SE.account_of(n) for n in p} - {""}) > 1)
    return {"nodes": len(est.graph.nodes()), "edges": len(est.graph.edges()),
            "accounts": accounts, "store_seconds": round(stored, 1), "expected": cross}


def measure(path: str) -> dict:
    """Compute the estate from the stored rows, as the estate job does."""
    from engine import cnapp_correlate as C
    C.TOP_N = 10 ** 9                       # report every path, to compare against truth
    reg, svc = _service(path)
    t = time.time()
    out = svc.estate(force=True)["aws"]
    seconds = time.time() - t
    reg.close()
    return {"seconds": round(seconds, 1), "peak_mb": round(peak_mb()),
            "paths": sorted(p["nodes"] for p in out["paths"]),
            "coverage": out["coverage"], "accounts": len(out["accounts"])}


if __name__ == "__main__":
    print(json.dumps(measure(sys.argv[1])))
