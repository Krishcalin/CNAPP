"""The dissect-backed userspace fs adapter (aws_sidescan_fs).

dissect + mkfs are unavailable on the dev host, so the real ext4/xfs byte-parse is
validated on a Linux CI runner (golden image). What IS testable here, and what these
cover: the offset view, the adapter's mapping of a dissect-style entry tree onto the
FilesystemExtractor protocol, and the never-false-clean guarantee — an unreadable volume
raises SideScanUnavailable rather than returning an empty (false-clean) inventory.
"""
import io
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.aws_sidescan import FileStat
from engine.aws_sidescan_ebs import SideScanUnavailable
from engine.aws_sidescan_fs import DissectExtractor, _DissectFsExtractor, _OffsetIO


# ── _OffsetIO ────────────────────────────────────────────────────────────────
def test_offset_io_reads_relative_to_base():
    src = io.BytesIO(b"HEADERxxxxFSDATA-here")
    v = _OffsetIO(src, base=10)                     # filesystem starts at byte 10
    assert v.read(2) == b"FS"
    assert v.tell() == 2
    v.seek(0)
    assert v.read(7) == b"FSDATA-"


# ── _DissectFsExtractor over a fake dissect entry tree ───────────────────────
class _FakeEntry:
    def __init__(self, name, data=None, children=None):
        self.name = name
        self._data = data
        self._children = children

    def is_dir(self):
        return self._children is not None

    def open(self):
        return io.BytesIO(self._data or b"")

    def iterdir(self):
        return list(self._children or [])

    def stat(self):
        class S:
            st_size = len(self._data or b"")
            st_mode = 0o040755 if self._children is not None else 0o100644
            st_mtime = 1700000000
        return S()


class _FakeFS:
    def __init__(self, root):
        self._root = root

    def get(self, path):
        node = self._root
        for part in [p for p in path.strip("/").split("/") if p]:
            if node._children is None:
                raise FileNotFoundError(path)
            nxt = next((c for c in node._children if c.name == part), None)
            if nxt is None:
                raise FileNotFoundError(path)
            node = nxt
        return node


def _tree():
    osr = _FakeEntry("os-release", data=b'ID=ubuntu\nVERSION_ID="22.04"\n')
    etc = _FakeEntry("etc", children=[osr])
    shell = _FakeEntry("shell.php", data=b"<?php eval($_POST['x']); ?>")
    www = _FakeEntry("www", children=[shell])
    var = _FakeEntry("var", children=[www])
    return _DissectFsExtractor(_FakeFS(_FakeEntry("", children=[etc, var])))


def test_adapter_read_and_exists():
    ext = _tree()
    assert ext.exists("/etc/os-release")
    assert ext.read_file("/etc/os-release").startswith(b"ID=ubuntu")
    assert ext.read_file("/etc") is None            # a directory is not a file
    assert ext.read_file("/nope") is None
    assert not ext.exists("/nope")


def test_adapter_walk_yields_files():
    ext = _tree()
    files = sorted(ext.walk("/var", 100))
    assert files == ["/var/www/shell.php"]
    allfiles = sorted(ext.walk("/", 100))
    assert "/etc/os-release" in allfiles and "/var/www/shell.php" in allfiles


def test_adapter_stat():
    st = _tree().stat("/etc/os-release")
    assert isinstance(st, FileStat) and st.size > 0


# ── never-false-clean: an unreadable volume raises, not an empty inventory ────
def test_unreadable_volume_raises_rather_than_false_clean():
    blank = io.BytesIO(b"\x00" * 8192)              # no partition table, no ext/xfs superblock
    with pytest.raises(SideScanUnavailable):
        with DissectExtractor(blank):
            pass
