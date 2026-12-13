from __future__ import annotations

import hashlib
import io
import json
import shutil
import subprocess
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from test_break_glass_recovery import Provider, recovery_receipt

from bcf_governance.tooling import break_glass_reentry as reentry
from bcf_governance.tooling import routine_controller_prospective as prospective
from bcf_governance.tooling.ci_github_identity import MainIdentity

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "mjgolaszewski/bcf-governance"


def git(root, *args):
    return subprocess.run(
        ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args],
        cwd=root, check=True, capture_output=True, text=True,
    ).stdout.strip()


@pytest.fixture
def subject(tmp_path, monkeypatch):
    root = tmp_path / "candidate"
    root.mkdir()
    security = [
        "governance/break-glass-recovery.yml",
        "schemas/break-glass-recovery-policy.schema.json",
        "schemas/break-glass-recovery-receipt.schema.json",
        "schemas/recovery-reentry-authorization.schema.json",
    ]
    for name in security:
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, target)
    baseline = {"runner_security": {
        "trusted_controller_artifact": {
            "BCF_BOOTSTRAP_COMMIT_SHA": "c" * 40,
            "BCF_BOOTSTRAP_REPOSITORY_ID": "1207503211",
        },
        "trusted_controller_installation": {"installed_commit_sha": "c" * 40},
    }}
    policy = root / prospective.POLICY
    baseline_raw = yaml.safe_dump(baseline).encode()
    policy.write_bytes(baseline_raw)
    git(root, "init", "-q")
    git(root, "config", "user.name", "BCF Fixture")
    git(root, "config", "user.email", "fixture@example.invalid")
    git(root, "add", ".")
    git(root, "commit", "-qm", "fixture source")
    main = MainIdentity("1207503211", "main", git(root, "rev-parse", "HEAD"), git(root, "rev-parse", "HEAD^{tree}"))
    receipt = recovery_receipt()
    receipt["subject"] = {"commit": main.checkout_sha, "tree": main.tree_sha}
    receipt["resulting_installed_controller"] = main.checkout_sha
    receipt["controller_confirmation"].update(
        installed_commit_sha=main.checkout_sha,
        subject_commit_sha=main.checkout_sha, subject_tree_sha=main.tree_sha,
    )
    raw = json.dumps(receipt, sort_keys=True).encode()
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as output:
        output.writestr("receipt.json", raw)
    zipped = archive.getvalue()
    artifact = {
        "id": 99, "name": "bcf-break-glass-recovery-receipt-" + "1" * 32,
        "expired": False, "digest": "sha256:" + hashlib.sha256(zipped).hexdigest(),
        "workflow_run": {"id": 30},
    }
    authorization = reentry._authorization(
        root=root, receipt=receipt, receipt_artifact=artifact,
        source_commit=main.checkout_sha, source_tree=main.tree_sha, receipt_bytes=raw,
    )
    candidate = json.loads(json.dumps(baseline))
    candidate["runner_security"].update(
        trusted_controller_installation=receipt["controller_confirmation"],
        trusted_controller_recovery_reentry=authorization,
    )
    policy.write_text(yaml.safe_dump(candidate))
    git(root, "add", ".")
    git(root, "commit", "-qm", "fixture re-entry")

    class API(Provider):
        wrong_actor = False
        wrong_workflow = False
        main_advanced = False
        resolutions = 0

        def content(self, repository, path, *, ref):
            assert repository == REPOSITORY and ref == main.checkout_sha
            raw = baseline_raw if path == prospective.POLICY.as_posix() else (ROOT / path).read_bytes()
            return SimpleNamespace(content=raw)

        def repository_artifacts(self, _repository, *, name=None):
            return (artifact,) if name == artifact["name"] else ()

        def artifact_bytes(self, _repository, artifact_id, **_kwargs):
            assert str(artifact_id) == "99"
            return zipped

        def run(self, repository, run_id):
            value = super().run(repository, run_id)
            value.update(
                head_sha=main.checkout_sha, conclusion="success",
                repository={"id": 1207503211}, head_repository={"id": 1207503211},
            )
            if self.wrong_actor:
                value["actor"] = {"login": "other", "id": 42}
            if self.wrong_workflow:
                value["workflow_id"] = 42
            return value

    api = API()

    def current_main(*_args, **_kwargs):
        api.resolutions += 1
        if api.main_advanced and api.resolutions > 1:
            return MainIdentity(main.repository_id, main.default_branch, "9" * 40, main.tree_sha)
        return main

    def refresh_receipt():
        nonlocal zipped
        updated_raw = json.dumps(receipt, sort_keys=True).encode()
        updated_archive = io.BytesIO()
        with zipfile.ZipFile(updated_archive, "w") as output:
            output.writestr("receipt.json", updated_raw)
        zipped = updated_archive.getvalue()
        artifact["digest"] = "sha256:" + hashlib.sha256(zipped).hexdigest()
        candidate["runner_security"]["trusted_controller_recovery_reentry"] = reentry._authorization(
            root=root, receipt=receipt, receipt_artifact=artifact,
            source_commit=main.checkout_sha, source_tree=main.tree_sha, receipt_bytes=updated_raw,
        )
        policy.write_text(yaml.safe_dump(candidate))
        git(root, "add", ".")
        git(root, "commit", "-qm", "fixture forged producer identity")

    api.fixture_receipt = receipt
    api.refresh_receipt = refresh_receipt
    monkeypatch.setattr(prospective, "resolve_main", current_main)
    monkeypatch.setattr(reentry, "resolve_main", lambda *_a, **_k: main)
    monkeypatch.setattr(
        prospective, "resolve_self_controller_artifact",
        lambda *_a, **_k: pytest.fail("recovery observation must not invent ordinary custody"),
    )
    return root, api, main


def test_authenticated_producer_preserves_noncertifying_context(subject):
    root, api, main = subject
    result = prospective.prospective_reentry_observation(api, repository=REPOSITORY, repo_root=root)
    assert result["context"]["source"]["commit"] == main.checkout_sha
    assert result["context"]["candidate"]["commit"] == git(root, "rev-parse", "HEAD")
    assert all(value is False for value in result["context"]["authority"].values())
    assert result["frontier"]["release_authority"] is False
    assert result["frontier"]["successor"] == "protected_root_restoration_review_required"


@pytest.mark.parametrize("change", [
    "wrong_actor", "wrong_workflow", "changed_pin", "changed_confirmation",
    "changed_security_policy", "wrong_receipt_id", "dirty_candidate",
    "unpinned_workflow", "unpinned_actor", "main_advanced",
])
def test_producer_refuses_mismatched_provenance(subject, change):
    root, api, _main = subject
    if change in {"wrong_actor", "wrong_workflow"}:
        setattr(api, change, True)
    elif change == "unpinned_workflow":
        api.fixture_receipt["actor"]["workflow_id"] = "42"
        api.wrong_workflow = True
        api.refresh_receipt()
    elif change == "unpinned_actor":
        api.fixture_receipt["actor"].update(login="other", id="42")
        api.wrong_actor = True
        api.refresh_receipt()
    elif change == "main_advanced":
        api.main_advanced = True
    elif change == "changed_security_policy":
        path = root / "governance/break-glass-recovery.yml"
        path.write_text(path.read_text() + "\n# candidate-authored policy delta\n")
        git(root, "add", ".")
        git(root, "commit", "-qm", "fixture policy mismatch")
    else:
        path = root / prospective.POLICY
        value = yaml.safe_load(path.read_text())
        runner = value["runner_security"]
        if change == "changed_pin":
            runner["trusted_controller_artifact"]["BCF_BOOTSTRAP_COMMIT_SHA"] = "9" * 40
        elif change == "changed_confirmation":
            runner["trusted_controller_installation"]["probe_run_id"] = "31"
        elif change == "wrong_receipt_id":
            runner["trusted_controller_recovery_reentry"]["receipt_artifact"]["id"] = "98"
        else:
            value["uncommitted"] = True
        path.write_text(yaml.safe_dump(value))
        if change != "dirty_candidate":
            git(root, "add", ".")
            git(root, "commit", "-qm", "fixture custody mismatch")
    with pytest.raises(ValueError):
        prospective.prospective_reentry_observation(api, repository=REPOSITORY, repo_root=root)
