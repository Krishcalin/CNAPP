"""Registries managed in the console, and every registry's latest scan (schema v57).

A registry added in the console is stored as the same definition ``CNAPP_REGISTRIES`` holds,
and is validated by the same ``aws_registry_connectors.parse_connector``, so the console and
the hub's configuration obey one set of rules. The credential is typed once: the hub hands it
to its secret writer (``cnapp_connectors.store_secret``) and keeps only the returned
``secretsmanager://`` or ``ssm://`` reference. Nothing here returns or logs a credential.

What this module adds:

* ``check_description`` and ``check_labels``: a registry's description and labels (the
  label rule is the one scope labels use).
* ``jfrog_cloud_host``: JFrog Cloud's Docker hosts, from JFrog's documentation
  (docs.jfrog.com, "Additional Docker Information": on SaaS the repository path method is
  ``<INSTANCE_NAME>.jfrog.io/<REPO_KEY>`` and the subdomain method
  ``<INSTANCE_NAME>-<REPO_KEY>.jfrog.io``). An instance name with a dot is refused, so a full
  hostname is never turned into ``company.example.com.jfrog.io``.
* ``scan_status``: a scan is ``completed`` only when nothing fell short; ``incomplete`` when a
  part could not be read or an image could not be scanned; ``failed`` when nothing could be.
* ``is_due``: when the worker should scan a registry again.
* ``RegistryAdminStore``: the two v57 tables.
"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional

#: The scope-label rule (hub/cnapp_scopes.TAG), so a label means the same everywhere.
LABEL = re.compile(r"^[A-Za-z0-9._:/=-]{1,63}$")
MAX_LABELS = 20
MAX_DESCRIPTION = 500
#: A console-created registry's id; a hub-config id is whatever CNAPP_REGISTRIES names.
CONNECTOR_ID = re.compile(r"^reg-[0-9a-f]{12}$")
_JFROG_INSTANCE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
STATUSES = ("completed", "incomplete", "failed")
TRIGGERS = ("manual", "scheduled")
#: The definition keys the console may set. Anything else in a request is refused, so a
#: request cannot set ``secret_ref``, ``workspace_id`` or ``connector_id`` directly.
EDITABLE = ("name", "type", "host", "enabled", "auth", "username", "images", "repositories",
            "newest_n", "max_image_bytes", "discover", "max_repositories", "config",
            "include", "exclude", "scan_interval_hours")
#: Request keys that are not definition keys.
META = ("description", "labels", "secret", "jfrog_cloud")


class RegistryAdminError(ValueError):
    """A request the console may not make; the message says why."""


class RegistryReadOnly(RegistryAdminError):
    """The registry is declared in the hub's configuration, so the console cannot change it."""


def check_description(d) -> str:
    if d is None:
        return ""
    if not isinstance(d, str):
        raise RegistryAdminError("description must be text")
    d = d.strip()
    if len(d) > MAX_DESCRIPTION:
        raise RegistryAdminError(f"description is at most {MAX_DESCRIPTION} characters")
    return d


def check_labels(labels) -> List[str]:
    if labels is None:
        return []
    if not isinstance(labels, list):
        raise RegistryAdminError("labels must be a list")
    out: List[str] = []
    for t in labels:
        t = str(t).strip() if isinstance(t, str) else None
        if not t or not LABEL.match(t):
            raise RegistryAdminError("a label is 1 to 63 letters, digits or . _ : / = -")
        if t not in out:
            out.append(t)
    if len(out) > MAX_LABELS:
        raise RegistryAdminError(f"a registry holds at most {MAX_LABELS} labels")
    return out


def jfrog_cloud_host(instance, *, layout: str = "repository_path",
                     repo_key: Optional[str] = None) -> str:
    """The Docker host of a JFrog Cloud instance (see the module note for the source)."""
    name = str(instance or "").strip().lower()
    if "." in name:
        raise RegistryAdminError("a JFrog Cloud instance is the name before .jfrog.io "
                                 "(acme for acme.jfrog.io), not a hostname")
    if not _JFROG_INSTANCE.match(name):
        raise RegistryAdminError("a JFrog Cloud instance name is letters, digits and dashes")
    if layout == "host":
        key = str(repo_key or "").strip().lower()
        if not _JFROG_INSTANCE.match(key):
            raise RegistryAdminError("the subdomain method needs the repository key "
                                     "(letters, digits and dashes)")
        return f"{name}-{key}.jfrog.io"
    if layout == "api":
        raise RegistryAdminError("JFrog Cloud uses the repository path or the subdomain "
                                 "method; the api layout is for a self-hosted reverse proxy")
    return f"{name}.jfrog.io"


def definition_from(body: dict, *, previous: Optional[dict] = None) -> dict:
    """The stored definition after applying a console request to ``previous`` (None when
    creating). Refuses keys the console may not set. ``jfrog_cloud`` ({"instance"}) sets the
    host from JFrog Cloud's documented format."""
    if not isinstance(body, dict):
        raise RegistryAdminError("the request body must be an object")
    unknown = sorted(k for k in body if k not in EDITABLE and k not in META)
    if unknown:
        raise RegistryAdminError(f"unknown or read-only field(s): {', '.join(unknown)}")
    d = dict(previous or {})
    for k in EDITABLE:
        if k in body:
            d[k] = body[k]
    cloud = body.get("jfrog_cloud")
    if cloud is not None:
        if not isinstance(cloud, dict) or not cloud.get("instance"):
            raise RegistryAdminError("jfrog_cloud must be {\"instance\": \"<name>\"}")
        if str(d.get("type") or "").lower() not in ("artifactory", "jfrog"):
            raise RegistryAdminError("jfrog_cloud is a setting of a JFrog Artifactory registry")
        cfg = d.get("config") if isinstance(d.get("config"), dict) else {}
        d["host"] = jfrog_cloud_host(cloud["instance"],
                                     layout=str(cfg.get("layout") or "repository_path"),
                                     repo_key=cfg.get("repo_key"))
        d["jfrog_cloud"] = {"instance": str(cloud["instance"]).strip().lower()}
    elif "host" in body:
        d.pop("jfrog_cloud", None)
    return d


#: What the side-scan engine writes in a note when it inventoried or matched less than the
#: image holds (engine/aws_sidescan.sidescan_filesystem, collect_app_packages). An image
#: carrying one was pulled and read, yet its count of vulnerabilities is a count over part
#: of its software, so the row may not read "no known CVE".
UNMATCHED_MARKERS = ("inventory skipped", "packages unmatched", "not CVE-matched",
                     "CVE match skipped", "not inventoried", "inventory may be incomplete",
                     "inventory is incomplete")
NO_SIGNATURES = ("no vulnerability signatures are loaded on this hub, so no package was "
                 "matched against any CVE")


def match_state(ok: bool, notes, signatures_loaded: bool) -> dict:
    """Whether an image's packages were matched against vulnerability signatures:
    ``{"matched", "match_note"}``. ``matched`` is True only when signatures were loaded and
    the engine reported no part of the inventory or the match as skipped. An image that
    could not be scanned at all is not matched either, and its own ``note`` says why."""
    if not ok:
        return {"matched": False, "match_note": ""}
    why = [] if signatures_loaded else [NO_SIGNATURES]
    why += [n for n in (notes or ()) if isinstance(n, str)
            and any(m in n for m in UNMATCHED_MARKERS)]
    return {"matched": not why, "match_note": "; ".join(why)}


def scan_status(entry: dict) -> str:
    """``completed`` only when enumeration fell short nowhere, every image was scanned and
    no scanned image says its packages were matched short (``matched`` is False; a row
    stored before that field existed does not say, and is read as it was)."""
    images = entry.get("images") or []
    short = (bool(entry.get("gaps")) or any(not im.get("ok") for im in images)
             or any(im.get("matched") is False for im in images))
    if not short:
        return "completed"
    return "incomplete" if any(im.get("ok") for im in images) else "failed"


def is_due(scanned_at: Optional[int], every_hours: int, now: int) -> bool:
    if not every_hours:
        return False
    return scanned_at is None or int(now) - int(scanned_at) >= int(every_hours) * 3600


class RegistryAdminStore:
    """The v57 tables: ``registry_connections`` and ``registry_scans``."""

    def __init__(self, backend):
        self._be = backend

    @staticmethod
    def _row(r) -> dict:
        r = dict(r)
        return {"connector_id": r["connector_id"], "workspace_id": r["workspace_id"],
                "definition": json.loads(r["definition_json"]), "secret_ref": r["secret_ref"],
                "description": r["description"], "labels": json.loads(r["labels_json"]),
                "created_by": r["created_by"], "created_at": r["created_at"],
                "updated_by": r["updated_by"], "updated_at": r["updated_at"]}

    def connections(self) -> List[dict]:
        return [self._row(r) for r in self._be.query_all(
            "SELECT * FROM registry_connections ORDER BY created_at, connector_id")]

    def connection(self, connector_id: str) -> Optional[dict]:
        r = self._be.query_one("SELECT * FROM registry_connections WHERE connector_id = ?",
                               (connector_id,))
        return self._row(r) if r else None

    def put_connection(self, connector_id: str, workspace_id: str, definition: dict, *,
                       secret_ref: Optional[str], description: str, labels: List[str],
                       actor: str, now: int) -> dict:
        old = self.connection(connector_id)
        with self._be.transaction():
            self._be.execute("DELETE FROM registry_connections WHERE connector_id = ?",
                             (connector_id,))
            self._be.execute(
                "INSERT INTO registry_connections(connector_id, workspace_id, definition_json, "
                "secret_ref, description, labels_json, created_by, created_at, updated_by, "
                "updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (connector_id, workspace_id, json.dumps(definition, sort_keys=True), secret_ref,
                 description, json.dumps(labels), old["created_by"] if old else actor or "",
                 old["created_at"] if old else int(now), actor or "", int(now)))
        return self.connection(connector_id)

    def delete_connection(self, connector_id: str) -> None:
        with self._be.transaction():
            self._be.execute("DELETE FROM registry_connections WHERE connector_id = ?",
                             (connector_id,))
            self._be.execute("DELETE FROM registry_scans WHERE connector_id = ?",
                             (connector_id,))

    def put_scan(self, connector_id: str, workspace_id: str, entry: dict, *, trigger: str,
                 now: int) -> str:
        status = scan_status(entry)
        with self._be.transaction():
            self._be.execute("DELETE FROM registry_scans WHERE connector_id = ?",
                             (connector_id,))
            self._be.execute(
                "INSERT INTO registry_scans(connector_id, workspace_id, scanned_at, status, "
                "scan_trigger, result_json) VALUES(?,?,?,?,?,?)",
                (connector_id, workspace_id, int(now), status,
                 trigger if trigger in TRIGGERS else "manual", json.dumps(entry)))
        return status

    def scan(self, connector_id: str) -> Optional[dict]:
        r = self._be.query_one("SELECT * FROM registry_scans WHERE connector_id = ?",
                               (connector_id,))
        if not r:
            return None
        r = dict(r)
        return {**json.loads(r["result_json"]), "status": r["status"],
                "trigger": r["scan_trigger"], "scanned_epoch": r["scanned_at"]}

    def scanned_at(self) -> Dict[str, int]:
        return {dict(r)["connector_id"]: dict(r)["scanned_at"] for r in self._be.query_all(
            "SELECT connector_id, scanned_at FROM registry_scans")}
