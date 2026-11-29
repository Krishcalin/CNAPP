"""Every file, module and name a document points to exists.

A guide that names ``engine/x.py``, ``engine/x.thing`` or ``lib/foo.ts`` is a promise that a
reader will find it there. A rename or a deletion that forgets the document leaves the
reader at a dead end (``components/HopConditions.tsx`` was named a day after it was
removed). This reads every backticked path in the documents a reader trusts and fails on
one that does not resolve:

* ``engine/x.py``, ``deploy/y/README.md``: the file exists;
* ``engine/x`` or ``engine/x.thing``: ``engine/x.py`` exists and, for ``.thing``, defines
  ``thing`` (a function, a class, or an assignment at the top of a class or the module);
* ``lib/foo.ts``, ``components/Foo.tsx``: under ``frontend/src``; a ``.name`` after a
  console file is an ``export`` of it.

CHANGELOG.md is history, and an old name in it is right, so it is not read.
"""
import glob
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

DOCS = ("docs/claude/*.md", "CLAUDE.md", "README.md", "NETWORK.md", "deploy/**/README.md",
        "frontend/README.md")
TOP = ("engine/", "hub/", "providers/", "store/", "tests/", "scripts/", "deploy/", "docs/",
       "frontend/", "compliance/", "mitre/")
CONSOLE = ("lib/", "components/", "routes/", "state/", "api/")
_REF = re.compile(r"`([A-Za-z0-9_./\-]+)`")

#: (document, reference) -> why it is not a path in this repository.
_GOOGLE_TOOLS = "a file of Google's marketplace-k8s-app-tools repository, cited as a source"
NOT_OURS = {
    ("deploy/marketplace/gcp/README.md", "docs/billing-integration.md"): _GOOGLE_TOOLS,
    ("deploy/marketplace/gcp/README.md", "docs/building-deployer-helm.md"): _GOOGLE_TOOLS,
    ("deploy/marketplace/gcp/README.md", "docs/schema.md"): _GOOGLE_TOOLS,
}


def _defines(path: str, name: str) -> bool:
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    if path.endswith(".py"):
        return bool(re.search(rf"^\s*(def|class|async def)\s+{re.escape(name)}\b|"
                              rf"^\s*{re.escape(name)}\s*(:|=)", src, re.M))
    return bool(re.search(rf"export\s+(async\s+)?(function|const|class|interface|type)\s+"
                          rf"{re.escape(name)}\b", src))


def resolves(ref: str) -> bool:
    """Whether a backticked reference names something that exists."""
    if ref.startswith(CONSOLE):
        ref = "frontend/src/" + ref
    if os.path.exists(os.path.join(ROOT, ref)):
        return True
    for ext in (".py", ".ts", ".tsx"):
        if os.path.exists(os.path.join(ROOT, ref + ext)):
            return True
    # module.name: the longest prefix that is a file, and the rest a name it defines
    head, _, name = ref.rpartition(".")
    while head:
        for ext in ("", ".py", ".ts", ".tsx"):
            f = os.path.join(ROOT, head + ext)
            if os.path.isfile(f) and f.endswith((".py", ".ts", ".tsx")):
                return _defines(f, name.split(".")[-1])
        head, _, more = head.rpartition(".")
        name = more + "." + name
    return False


def _refs():
    for pattern in DOCS:
        for f in sorted(glob.glob(os.path.join(ROOT, pattern), recursive=True)):
            rel = os.path.relpath(f, ROOT).replace("\\", "/")
            with open(f, encoding="utf-8") as fh:
                text = fh.read()
            for m in _REF.finditer(text):
                ref = m.group(1).rstrip(".")
                if not ref.startswith(TOP) and not (ref.startswith(CONSOLE) and
                                                    re.search(r"\.tsx?(\.|$)", ref)):
                    continue
                if ref.endswith("/"):
                    continue
                yield rel, ref


def test_every_path_a_document_names_exists():
    dead = sorted({(rel, ref) for rel, ref in _refs()
                   if (rel, ref) not in NOT_OURS and not resolves(ref)})
    assert not dead, "documents name what is not there:\n" + "\n".join(f"  {d}: {r}" for d, r in dead)


def test_the_resolver_sees_a_dead_name_and_a_live_one():
    assert resolves("engine/cnapp_pathproof.py") and resolves("engine/cnapp_pathproof")
    assert resolves("engine/cnapp_pathproof.prove_paths")
    assert resolves("lib/hopReasons.ts") and resolves("lib/hopReasons.edgeReasons")
    assert not resolves("engine/cnapp_pathproof.no_such_function")
    assert not resolves("components/NoSuchComponent.tsx")
    # every exception still names what it says it names: none is in the tree
    assert all(not resolves(ref) for _d, ref in NOT_OURS)
