import dataclasses
import json
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import mirror_v2_cutover as cutover
from mirror_release_assets import AssetSpec, TargetAsset


class CutoverTests(unittest.TestCase):
    def test_exact_frozen_bootstrap_and_only_change_legacy_launcher(self):
        old = {"assetName": cutover.LAUNCHER, "size": 20, "sha256": "a" * 64, "version": "1.6.3"}
        new = {**old, "size": 21, "sha256": "b" * 64, "version": "1.7.3"}
        original = {"version": "2026.12.13-dev.147", "contentHash": "1" * 64, "launcherUpdate": old,
                    "fullPackages": [], "initialPackages": [],
                    "mirrorTransport": {"segmentedAssets": []}, "other": ["unchanged"]}
        blob = json.dumps(original).encode()
        sha = cutover.branches.exact_sha(blob)
        boot = {"assetName": f"bootstrap-{sha}.json", "size": len(blob), "sha256": sha}
        current = {"launcherUpdate": new, "bootstrap": {"gitea": boot, "snapshot": original}}
        blocked = [{"tag": cutover.TAG, "name": obj["assetName"], "size": obj["size"], "sha256": obj["sha256"],
                    "actualSizes": sizes} for obj, sizes in [(boot, []), (new, [20])]]
        plan = {"releaseGate": {"game": cutover.APPROVED_GOAL[0], "launcher": cutover.APPROVED_GOAL[1],
                                "blocked": blocked}, "source": {"game-files": "stub"}}
        with patch.object(cutover.branches, "commit_document", return_value=current), \
                patch.object(cutover.branches, "read", return_value=blob), \
                patch.object(cutover.branches, "inventory", return_value={}):
            reviewed = cutover.reviewed_inputs(plan)
            self.assertEqual(reviewed[0].sha256, sha)
            self.assertEqual(reviewed[1], blob)
            self.assertEqual(json.loads(reviewed[6]), {**original, "launcherUpdate": new})
            blocked.append({**blocked[0], "name": "unrelated.zip"})
            with self.assertRaisesRegex(ValueError, "fresh review"):
                cutover.reviewed_inputs(plan)
            blocked.pop()
            with patch.object(cutover.branches, "base_assets", return_value=[(cutover.TAG, "base.1.bin", 9, sha)]):
                with self.assertRaisesRegex(ValueError, "Missing legacy base piece"):
                    cutover.reviewed_inputs(plan)

    def test_promotion_preserves_exact_old_attachment(self):
        old_uuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        pending_uuid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        old = TargetAsset(11, old_uuid, cutover.LAUNCHER, 20, f"https://gitea.com/attachments/{old_uuid}")
        pending = TargetAsset(12, pending_uuid, "staged", 21, f"https://gitea.com/attachments/{pending_uuid}")
        spec = AssetSpec(cutover.LAUNCHER, 21, "b" * 64, "launcher")
        attachments = {row.id: row for row in (old, pending)}
        client = Mock()

        def refresh(_):
            groups = {}
            for row in attachments.values():
                groups.setdefault(row.name, []).append(row)
            return {}, groups

        def rename(**kwargs):
            row = kwargs["asset"]
            self.assertEqual(attachments[row.id], row)
            attachments[row.id] = dataclasses.replace(row, name=kwargs["name"])
            return attachments[row.id]

        client.refresh_assets.side_effect = refresh
        with patch.object(cutover.release, "rename_with_reconciliation", side_effect=rename) as switch, \
                patch.object(cutover.release, "verify_public_target"), \
                patch.object(cutover.release, "verify_public_canonical") as final:
            receipt = cutover.promote(client, 1, pending, spec, old, Path("."))
            self.assertEqual(receipt["id"], pending.id)
            self.assertEqual(receipt["previous"]["id"], old.id)
            self.assertEqual(attachments[old.id], dataclasses.replace(old, name=receipt["previous"]["name"]))
            self.assertEqual([x.kwargs["asset"].id for x in switch.call_args_list], [pending.id, old.id])
            final.assert_called_once()
            client.delete.assert_not_called()


if __name__ == "__main__":
    unittest.main()
