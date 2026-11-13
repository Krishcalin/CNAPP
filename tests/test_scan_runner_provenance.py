"""P1.8 — the overwatch-scan runner names the code it scanned.

``--repo-uri`` / ``--commit`` / ``--ref`` stamp a SARIF ``versionControlProvenance`` entry
into every REPOSITORY engine's document (gap documents included), so the hub can record
which commit a finding was seen at, trace it to the image built from that commit, and
verify a fix by a later clean scan. Image engines are never stamped: they scanned an
image, not the checkout. A commit that is not a full object id is a configuration error.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import aws_ingest, cnapp_scan_runner as R                    # noqa: E402
from test_scan_runner import RULES, FakeEngines, _tree                   # noqa: E402

COMMIT = "c" * 40


@pytest.fixture
def repo(tmp_path):
    return _tree(str(tmp_path / "src"))


def _run(repo, out, *extra, image=None):
    argv = ["--target", repo, "--out", str(out), "--rules-dir", RULES, *extra]
    if image:
        argv += ["--image-archive", image]
    return R.main(argv, execute=FakeEngines(repo), environ={"PATH": os.environ.get("PATH", "")})


def test_every_repository_sarif_names_the_repository_and_commit(repo, tmp_path):
    out = tmp_path / "out"
    rc = _run(repo, out, "--repo-uri", "https://github.com/acme/api", "--commit",
              COMMIT.upper(), "--ref", "main")
    assert rc == 0
    stamped = 0
    for name in os.listdir(out):
        if not name.endswith(".sarif.json"):
            continue
        doc = json.load(open(out / name))
        for run in doc["runs"]:
            assert run["versionControlProvenance"] == [{
                "repositoryUri": "https://github.com/acme/api", "revisionId": COMMIT,
                "branch": "main"}], name
            stamped += 1
        parsed = aws_ingest.parse_document(doc)
        for cr in parsed.code_runs:                         # the hub reads it back
            assert (cr["repo"], cr["commit"], cr["ref"]) == ("github.com/acme/api", COMMIT,
                                                            "main")
    assert stamped >= 5


def test_image_engines_are_never_stamped(repo, tmp_path):
    img = tmp_path / "image.tar"
    img.write_bytes(b"x")
    out = tmp_path / "out"
    _run(repo, out, "--repo-uri", "https://github.com/acme/api", "--commit", COMMIT,
         image=str(img))
    doc = json.load(open(out / "trivy-image-secrets.sarif.json"))
    assert all("versionControlProvenance" not in r for r in doc["runs"])


def test_without_repo_uri_nothing_is_stamped(repo, tmp_path):
    out = tmp_path / "out"
    assert _run(repo, out) == 0
    doc = json.load(open(out / "opengrep.sarif.json"))
    assert all("versionControlProvenance" not in r for r in doc["runs"])


def test_a_gap_document_is_stamped_so_it_can_never_clear_the_commit():
    o = R.Outcome("opengrep", "opengrep", "sast",
                  R.gap_sarif("opengrep", "opengrep", "", "timed out"), False)
    assert R.stamp_provenance([o], "https://github.com/acme/api", COMMIT, None) == 1
    parsed = aws_ingest.parse_document(o.doc)
    assert parsed.code_runs[0]["complete"] is False
    assert parsed.code_runs[0]["commit"] == COMMIT


@pytest.mark.parametrize("extra, why", [
    (["--repo-uri", "https://github.com/acme/api", "--commit", "main"], "full commit id"),
    (["--repo-uri", "https://github.com/acme/api", "--commit", "abc1234"], "full commit id"),
    (["--commit", COMMIT], "need --repo-uri"),
    (["--ref", "main"], "need --repo-uri"),
])
def test_provenance_that_cannot_place_the_code_is_a_configuration_error(repo, tmp_path,
                                                                        extra, why, capsys):
    fake = FakeEngines(repo)
    rc = R.main(["--target", repo, "--out", str(tmp_path / "o"), "--rules-dir", RULES, *extra],
                execute=fake, environ={"PATH": os.environ.get("PATH", "")})
    assert rc == R.EXIT_INCOMPLETE and why in capsys.readouterr().err


def test_repo_uri_needs_a_target(tmp_path, capsys):
    img = tmp_path / "image.tar"
    img.write_bytes(b"x")
    rc = R.main(["--image-archive", str(img), "--out", str(tmp_path / "o"),
                 "--repo-uri", "https://github.com/acme/api"], environ={})
    assert rc == R.EXIT_INCOMPLETE and "give --target" in capsys.readouterr().err


def test_a_token_in_the_repo_uri_reaches_neither_the_sarif_nor_the_log(repo, tmp_path, capsys):
    """Adversarial pass. GitLab's CI_REPOSITORY_URL is
    https://gitlab-ci-token:<job token>@host/group/project.git, and it is the obvious
    value to pass. The SARIF is posted to the hub and the log is kept by CI."""
    out = tmp_path / "out"
    rc = _run(repo, out, "--repo-uri",
              "https://gitlab-ci-token:glcbt-T0KENVALUE@gitlab.example.com/acme/api.git",
              "--commit", COMMIT)
    assert rc in (0, 1)
    stamped = 0
    for name in os.listdir(out):
        text = (out / name).read_text(encoding="utf-8")
        assert "T0KENVALUE" not in text and "gitlab-ci-token" not in text, name
        stamped += text.count("https://gitlab.example.com/acme/api.git")
    assert stamped
    io = capsys.readouterr()
    assert "T0KENVALUE" not in io.out + io.err
    assert R.clean_repo_uri("git@github.com:acme/api.git") == "git@github.com:acme/api.git"
