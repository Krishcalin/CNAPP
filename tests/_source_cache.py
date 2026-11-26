"""One read and one parse of each source file per test run, shared by the code guards.

The guard tests (zero telemetry, the decisions, layering, unreached modules, partition
literals, f-string placeholders, read failures) each walk most of the repository. Each used
to read and parse every file for itself, once per test: the same few hundred files parsed
again and again was most of their run time. They now share these two caches.

Safe because no guard mutates a tree: they only walk it. A test that needs to change a tree
must parse its own copy.
"""
from __future__ import annotations

import ast
import functools
import os


def _key(path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


@functools.lru_cache(maxsize=None)
def _text(key: str) -> str:
    with open(key, encoding="utf-8") as fh:
        return fh.read()


@functools.lru_cache(maxsize=None)
def _tree(key: str) -> ast.Module:
    return ast.parse(_text(key), key)


def text(path) -> str:
    """The file's source, read once per run."""
    return _text(_key(path))


def tree(path) -> ast.Module:
    """The file's syntax tree, parsed once per run. Walk it; never change it."""
    return _tree(_key(path))
