"""Agentless AWS Lambda artifact side-scan (LMB-07 vulnerable-dependency detection).

Pure core: LambdaArtifactExtractor presents a Lambda function's deployment zip
(-> /var/task) and its layer zips (-> /opt) as a merged FilesystemExtractor, so the
UNCHANGED aws_sidescan pipeline (collect_app_packages -> match_vulns) finds vulnerable
dependencies with zero AWS and zero disk. The ONLY live step is fetch_lambda_artifact,
which takes an injected http_get so orchestration stays fully mock-testable.
"""
import io
import zipfile
from typing import Callable, Dict, List, Optional, Tuple

from engine.aws_sidescan import DictExtractor, _norm_tar_path


class LambdaArtifactUnavailable(Exception):
    """Raised when a Lambda artifact cannot be fetched/decoded (never a false-clean)."""


def merge_lambda_artifact(function_zip: Optional[bytes], layer_zips=(), *,
                          max_file_bytes: int = 5_000_000,
                          max_total_bytes: int = 300_000_000,
                          max_entries: int = 200_000,
                          notes: Optional[List[str]] = None) -> Dict[str, bytes]:
    """Unzip the function code under /var/task and each layer under /opt (later layers
    overwrite earlier, mirroring the Lambda runtime) into a merged path->bytes map.
    PURE and fail-open: a bad zip / oversize entry becomes a note, never a crash.

    Three bounds, each stated in ``notes`` when it trips: ``max_file_bytes`` per entry,
    ``max_total_bytes`` of bytes READ (an entry skipped for its size still cost that much
    decompression, so it counts), and ``max_entries`` across the artifact. An entry that
    cannot be read (a bad CRC, an encrypted or unsupported entry) is counted and stated
    too: its dependencies are unread, not absent."""
    merged: Dict[str, bytes] = {}
    total = 0
    entries = 0
    unreadable: List[str] = []

    def _add(blob: Optional[bytes], prefix: str):
        nonlocal total, entries
        if not blob:
            return
        try:
            zf = zipfile.ZipFile(io.BytesIO(blob))
        except Exception as e:
            if notes is not None:
                notes.append(f"lambda artifact unreadable: {e}")
            return
        try:
            infos = zf.infolist()
        except Exception as e:
            if notes is not None:
                notes.append(f"lambda artifact entries could not be listed: {e}")
            infos = []
        for info in infos:
            rel = None
            try:
                if info.is_dir():
                    continue
                rel = _norm_tar_path(info.filename)      # strip ./, leading /, reject ..
                if not rel:
                    continue
                entries += 1
                if entries > max_entries:
                    if notes is not None:
                        notes.append(f"lambda artifact entry cap {max_entries} reached — "
                                     "truncated")
                    return
                if total > max_total_bytes:
                    if notes is not None:
                        notes.append(f"lambda artifact total cap {max_total_bytes} reached — truncated")
                    return
                # Read through a BOUNDED stream — do NOT trust info.file_size (a crafted
                # zip can understate it and force full-stream decompression = zip-bomb DoS).
                with zf.open(info) as fh:
                    data = fh.read(max_file_bytes + 1)
                total += len(data)                       # read is read, kept or not
                if len(data) > max_file_bytes:
                    if notes is not None:
                        notes.append(f"lambda artifact entry >{max_file_bytes}B skipped: {rel}")
                    continue
                merged[prefix + "/" + rel] = data
            except Exception as e:
                unreadable.append(f"{rel or '?'} ({type(e).__name__})")
                continue

    _add(function_zip, "/var/task")
    for lz in (layer_zips or ()):
        _add(lz, "/opt")
    if unreadable and notes is not None:
        more = len(unreadable) - 3
        notes.append(f"{len(unreadable)} lambda artifact entr"
                     f"{'y' if len(unreadable) == 1 else 'ies'} could not be read: "
                     f"{'; '.join(unreadable[:3])}{f' and {more} more' if more > 0 else ''} "
                     "— their contents were NOT scanned")
    return merged


class LambdaArtifactExtractor(DictExtractor):
    """FilesystemExtractor over a Lambda function zip + its layer zips. Subclasses
    DictExtractor so read_file/exists/walk/stat are the already-validated pure
    implementations — the artifact scans byte-identically to the test double."""

    def __init__(self, function_zip: Optional[bytes], layer_zips=(), *,
                 notes: Optional[List[str]] = None, **caps):
        super().__init__(merge_lambda_artifact(function_zip, layer_zips, notes=notes, **caps))


def fetch_lambda_artifact(lmb_client, function_name: str, *,
                          http_get: Callable[[str], bytes],
                          max_bytes: int = 300_000_000,
                          notes: Optional[List[str]] = None
                          ) -> Tuple[Optional[bytes], List[bytes], Optional[str]]:
    """LIVE seam (the only network step): resolve a function's code zip + layer zips.
    Returns (function_zip, layer_zips, package_type). PackageType=='Image' returns
    (None, [], 'Image') so the caller routes to the ECR image path. Both lmb_client
    and http_get are injected so this is fully mock-testable; production http_get is a
    ~5-line urllib.request wrapper with a byte cap + timeout (no new dependency)."""
    try:
        resp = lmb_client.get_function(FunctionName=function_name)
    except Exception as e:
        raise LambdaArtifactUnavailable(f"get_function failed: {e}")
    cfg = resp.get("Configuration", {}) or {}
    if cfg.get("PackageType") == "Image":
        return None, [], "Image"
    code_url = (resp.get("Code", {}) or {}).get("Location")
    function_zip = None
    if code_url:
        try:
            function_zip = http_get(code_url)
        except Exception as e:
            if notes is not None:
                notes.append(f"lambda code download failed: {e}")
    layer_zips: List[bytes] = []
    for layer in cfg.get("Layers", []) or []:
        arn = layer.get("Arn") if isinstance(layer, dict) else None
        if not arn:
            continue
        try:
            lv = lmb_client.get_layer_version_by_arn(Arn=arn)
            loc = (lv.get("Content", {}) or {}).get("Location")
            if loc:
                layer_zips.append(http_get(loc))
        except Exception as e:
            if notes is not None:
                notes.append(f"lambda layer download failed ({arn}): {e}")
    return function_zip, layer_zips, cfg.get("PackageType", "Zip")
