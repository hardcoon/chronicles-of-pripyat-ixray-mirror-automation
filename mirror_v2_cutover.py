"""One-time, reviewed dev.148 cutover using the existing Gitea Release."""

import argparse
import json
import os
import sys
import tempfile
import time
import uuid
from pathlib import Path

import mirror_distribution_branches as branches
import mirror_release_assets as release

TAG = branches.BASE_TAG
LEGACY = "manifest-dev.json"
LAUNCHER = "ChroniclesLauncher.exe"
APPROVED_GOAL = ("2026.12.14-dev.148", "1.7.3")
LAUNCHER_URL = ("https://github.com/hardcoon/chronicles-of-pripyat-ixray/"
                "releases/download/dev-2026.08.26.1/" + LAUNCHER)


def asset(row, kind):
    _, name, size, sha = branches.spec(row, TAG)
    return release.AssetSpec(name, size, sha, kind)


def content_asset(name, data, kind):
    return release.AssetSpec(name, len(data), branches.exact_sha(data), kind)


def reviewed_inputs(plan):
    gate = plan["releaseGate"]
    branches.need((gate["game"], gate["launcher"]) == APPROVED_GOAL,
                  "This cutover is only for the reviewed dev.148 and launcher 1.7.3")
    channel = branches.commit_document(
        branches.GH_RAW + plan["source"]["game-files"] + "/" + branches.CHANNEL)
    bootstrap = asset(channel["bootstrap"]["gitea"], "bootstrap")
    exe = asset(channel["launcherUpdate"], "launcher")
    branches.need(exe.name == LAUNCHER and bootstrap.name == f"bootstrap-{bootstrap.sha256}.json",
                  "Unexpected launcher or bootstrap dependency")
    blockers = {item["name"]: item for item in gate["blocked"]}
    branches.need(len(gate["blocked"]) == 2 and set(blockers) == {bootstrap.name, exe.name},
                  "Any additional or changed Release dependency needs a fresh review")
    for spec in (bootstrap, exe):
        row = blockers[spec.name]
        branches.need((row["tag"], row["size"], row["sha256"]) == (TAG, spec.size, spec.sha256),
                      f"Unexpected pin for {spec.name}")

    original = branches.read(branches.release_url(TAG, LEGACY))
    branches.need(content_asset(bootstrap.name, original, "bootstrap") == bootstrap,
                  "The live legacy manifest cannot supply the immutable bootstrap bytes")
    legacy = json.loads(original)
    old_exe = asset(legacy["launcherUpdate"], "launcher")
    branches.need(blockers[bootstrap.name]["actualSizes"] == []
                  and blockers[exe.name]["actualSizes"] == [old_exe.size],
                  "The canonical launcher or immutable alias changed")
    snapshot = channel["bootstrap"]["snapshot"]
    branches.need((legacy["version"], legacy["contentHash"]) ==
                  (snapshot["version"], snapshot["contentHash"]),
                  "The old manifest does not describe the pinned fast-install base")
    archived = branches.fold_assets(branches.base_assets(legacy))
    live = branches.inventory(TAG)
    for key, (size, _) in archived.items():
        rows = live.get(key, [])
        branches.need(len(rows) == 1 and rows[0][1] == size, f"Missing legacy base piece {key[1]}")
    new_legacy = release.serialize_manifest({**legacy, "launcherUpdate": channel["launcherUpdate"]})
    new_legacy_spec = content_asset(LEGACY, new_legacy, "manifest")
    return (bootstrap, original, exe, old_exe, content_asset(LEGACY, original, "manifest"),
            new_legacy_spec, new_legacy, len(archived))


def stage(client, release_id, spec, path, temp):
    _, current = client.refresh_assets(TAG)
    existing = release.verified_pending_asset(current, spec, temp)
    if existing is not None:
        return existing
    suffix = f"{spec.sha256[:12]}-{int(time.time())}-{uuid.uuid4().hex[:6]}"
    candidate = release.upload_with_reconciliation(
        client=client, release_id=release_id, tag=TAG, source_path=path,
        target_name=f"{spec.name}.pending-{suffix}", spec=spec, temp_root=temp,
        cleanup_authorized=False)
    release.verify_public_target(candidate, spec, temp)
    return candidate


def promote(client, release_id, candidate, spec, previous, temp):
    _, before = client.refresh_assets(TAG)
    branches.need(release.target_by_id(before, candidate.id) == candidate
                  and release.target_candidates(before, spec.name) == ([] if previous is None else [previous]),
                  f"Attachment IDs changed before switching {spec.name}")
    release.require_unique_target_identities([candidate] if previous is None else [previous, candidate])
    new = release.rename_with_reconciliation(client=client, release_id=release_id, tag=TAG,
                                              asset=candidate, name=spec.name)
    release.verify_public_target(new, spec, temp)
    retired = None
    if previous is not None:
        checkpoint = (f"{spec.name}.previous-{previous.id}-{spec.sha256[:12]}-"
                      f"{int(time.time())}-{uuid.uuid4().hex[:6]}")
        retired = release.rename_with_reconciliation(client=client, release_id=release_id, tag=TAG,
                                                      asset=previous, name=checkpoint)
    _, after = client.refresh_assets(TAG)
    branches.need(release.target_candidates(after, spec.name) == [new]
                  and (retired is None or release.target_by_id(after, retired.id) == retired),
                  f"Could not prove the switch preserved the attachments for {spec.name}")
    release.verify_public_canonical(client, TAG, spec, temp)
    return {"id": new.id, "sha256": spec.sha256,
            "previous": None if retired is None else {"id": retired.id, "name": retired.name}}


def apply(repo, temp, plan, reviewed):
    boot, original, exe, old_exe, old_manifest, new_manifest, changed, _ = reviewed
    token = os.environ.get("GITEA_TOKEN", "")
    branches.require_gitea_owner(token)
    client = release.GiteaReleaseClient("https://gitea.com", "hardcoon/chronicles-of-pripyat-ixray-downloads", token)
    client.require_public_repo()
    existing, before_assets = client.refresh_assets(TAG)
    release_id = existing["id"]
    branches.need(existing["tag_name"] == TAG and not existing["draft"], "Wrong release target")
    previous = {}
    for spec in (old_exe, old_manifest):
        matches = release.target_candidates(before_assets, spec.name)
        branches.need(len(matches) == 1, f"No unique current attachment for {spec.name}")
        previous[spec.name] = matches[0]
        release.verify_public_target(matches[0], spec, temp)
    guard = ("ls-remote", "--refs", branches.TARGET, "refs/heads/main", "refs/tags/*")
    protected = branches.git(repo, *guard)[1]
    branches.need(branches.heads(repo, branches.ORIGIN) == plan["source"]
                  and branches.heads(repo, branches.TARGET) == plan["targetBefore"],
                  "Remote refs changed since review")

    (temp / boot.name).write_bytes(original)
    (temp / new_manifest.name).write_bytes(changed)
    release.download_file(LAUNCHER_URL, temp / exe.name, expected_size=exe.size, expected_sha256=exe.sha256)
    print("Verified the old base and both launcher identities; staging new bytes.", file=sys.stderr)
    staged = {spec.name: stage(client, release_id, spec, temp / spec.name, temp)
              for spec in (boot, exe, new_manifest)}
    receipts = {spec.name: promote(client, release_id, staged[spec.name], spec, previous.get(spec.name), temp)
                for spec in (boot, exe)}
    current_gate = branches.release_gate(plan["source"], plan["targetBefore"])
    print(f"Checked {current_gate['required']} release dependencies; verifying before the branch switch.", file=sys.stderr)
    published = branches.apply(repo, {**plan, "releaseGate": current_gate})
    print("Verified all three published Gitea refs; switching the legacy updater pointer.", file=sys.stderr)
    receipts[new_manifest.name] = promote(client, release_id, staged[new_manifest.name], new_manifest,
                                          previous[new_manifest.name], temp)
    branches.need(branches.heads(repo, branches.TARGET) == published
                  and branches.git(repo, *guard)[1] == protected, "Protected refs or published branches moved")
    _, after_assets = client.refresh_assets(TAG)
    for old in release.all_target_assets(before_assets):
        if old.name not in previous:
            branches.need(release.target_by_id(after_assets, old.id) == old,
                          f"Unrelated existing Gitea asset changed: {old.name}")
    return {"published": published, "stagedReleaseAssets": receipts, "archiveRefsUntouched": True,
            "releaseObjectsRequired": current_gate["required"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--inspect-approved-sha256")
    mode.add_argument("--apply-approved-sha256")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ixray-gitea-v2-cutover-") as work:
        temp = Path(work)
        repo = temp / "mirror.git"
        repo.mkdir()
        branches.git(repo, "init", "--bare", "--template=", "--initial-branch=parking")
        plan = branches.make_plan(repo)
        sha = branches.exact_sha(branches.plan_bytes(plan))
        branches.need(sha == (args.apply_approved_sha256 or args.inspect_approved_sha256),
                      "Live branch/release plan differs from the Hardcoon-reviewed SHA-256")
        reviewed = reviewed_inputs(plan)
        report = {"planSha256": sha, "zipBasePiecesAlreadyOnGitea": reviewed[-1],
                  "oldLegacySha256": reviewed[4].sha256, "newLegacySha256": reviewed[5].sha256}
        if args.apply_approved_sha256:
            report.update(apply(repo, temp, plan, reviewed))
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
