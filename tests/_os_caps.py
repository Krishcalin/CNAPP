"""What the host operating system can do, for tests that need it.

The suite runs on Linux and on Windows (.github/workflows/suite.yml runs both, because
"an OS-specific failure is the point"). A few tests need an operating-system feature
the host may not offer. They skip, saying which feature, ONLY when the host refuses it:
a Windows machine that can make symbolic links (CI's runners, or Developer Mode) runs
them, so a real Windows failure still shows. Nothing here hides a failure of the code
under test; each helper only stands in for the one call that sets the test up.
"""
from __future__ import annotations

import os

import pytest

#: ERROR_PRIVILEGE_NOT_HELD: Windows refuses to create a symbolic link to a process
#: without SeCreateSymbolicLinkPrivilege (an administrator, or Developer Mode on).
_WINERROR_PRIVILEGE_NOT_HELD = 1314

NO_SYMLINKS = ("this host may not create symbolic links (Windows without administrator "
               "rights or Developer Mode), and the test builds one")

NO_FIFOS = ("this operating system has no named pipes in the filesystem (os.mkfifo); "
            "the test is about never opening one")


#: For a test that asserts the scan runner's POSIX path handling: "/" in the image's
#: paths, ":" between rule directories, report paths made relative to a POSIX root.
#: The runner is a Linux program -- customers run it as the overwatch-scan image, its
#: engines are that image's binaries, and deploy/scan-runner/README.md says linux/amd64
#: only -- so on Windows these assertions describe a platform it never runs on. Only
#: the tests that assert POSIX paths carry this; the rest of the runner's tests run.
POSIX_SCAN_RUNNER = pytest.mark.skipif(
    os.name == "nt",
    reason="asserts the scan runner's POSIX paths; the runner runs only in its "
           "linux/amd64 image (deploy/scan-runner/README.md)")


def symlink(target, link, **kw) -> None:
    """os.symlink, or a skip naming why when the host refuses to make links at all."""
    try:
        os.symlink(target, link, **kw)
    except OSError as e:
        if getattr(e, "winerror", None) == _WINERROR_PRIVILEGE_NOT_HELD:
            pytest.skip(NO_SYMLINKS)
        raise


def mkfifo(path) -> None:
    """os.mkfifo, or a skip naming why when the operating system has none."""
    if not hasattr(os, "mkfifo"):
        pytest.skip(NO_FIFOS)
    os.mkfifo(path)
