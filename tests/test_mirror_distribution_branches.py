import http.client
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import call, patch

import mirror_distribution_branches as mirror


class MirrorDistributionTests(unittest.TestCase):
    a = "a" * 64
    b = "b" * 64

    def test_exact_contiguous_parts(self):
        logical = {"assetName": "whole.zip", "size": 20, "sha256": self.a}
        parts = [
            {"assetName": "one.bin", "size": 12, "offset": 0, "sha256": self.a},
            {"assetName": "two.bin", "size": 8, "offset": 12, "sha256": self.b},
        ]
        self.assertEqual(mirror.physical(logical, parts, "dev-channel"),
                         [("dev-channel", "one.bin", 12, self.a), ("dev-channel", "two.bin", 8, self.b)])
        with self.assertRaisesRegex(ValueError, "Noncontiguous"):
            mirror.physical(logical, [parts[0], {**parts[1], "offset": 11}], "dev-channel")

    def test_mutable_launcher_and_new_assets_are_not_certified_by_size(self):
        tag = "dev-channel"
        required = {(tag, "one.bin"): (12, self.a), (tag, "ChroniclesLauncher.exe"): (20, self.b),
                    (tag, "missing.bin"): (17, self.b), (tag, "uncertified.bin"): (11, self.a),
                    (tag, "ambiguous.bin"): (15, self.b)}
        available = {(tag, "one.bin"): [(1, 12)], (tag, "ChroniclesLauncher.exe"): [(2, 20)],
                     (tag, "uncertified.bin"): [(3, 11)], (tag, "ambiguous.bin"): [(4, 15), (5, 15)]}
        blocked, verify, retained = mirror.certify_required(
            required, required | {(tag, "uncertified.bin"): (11, self.b)}, available,
            {(tag, "ChroniclesLauncher.exe")})
        self.assertEqual([row["name"] for row in blocked], ["ambiguous.bin", "missing.bin"])
        self.assertEqual([row["name"] for row in verify], ["ChroniclesLauncher.exe", "uncertified.bin"])
        self.assertEqual([(row["name"], row["id"]) for row in retained], [("one.bin", 1)])

    def test_unready_release_does_not_read_credentials_or_push(self):
        with patch.object(mirror, "commit_document") as api, patch.object(mirror, "git") as git:
            with self.assertRaisesRegex(ValueError, "Stage and verify"):
                mirror.apply(Path("."), {"releaseGate": {"blocked": [{"name": "bootstrap.json"}]}})
            api.assert_not_called()
            git.assert_not_called()

    def test_scoped_gitea_credential_requires_verified_exclusive_admin(self):
        hardcoon = {"login": "hardcoon", "id": 239339}
        repo = {"owner": hardcoon, "full_name": "hardcoon/chronicles-of-pripyat-ixray-downloads",
                "permissions": {"push": True, "admin": True}}
        for participants in ([], [{"login": "somebody-else"}]):
            missing_scope = urllib.error.HTTPError(
                "https://gitea.com/api/v1/user", 403, "permission", {},
                io.BytesIO(b'{"message":"required=[read:user]"}'))
            with patch.object(mirror, "commit_document", side_effect=[missing_scope, hardcoon, repo]) as api, \
                    patch.object(mirror, "read", return_value=json.dumps(participants).encode()):
                if participants:
                    with self.assertRaisesRegex(ValueError, "exclusive Hardcoon admin"):
                        mirror.require_gitea_owner("fixture")
                else:
                    self.assertEqual(mirror.require_gitea_owner("fixture"), hardcoon)
                self.assertEqual(api.call_args_list[1].kwargs, {})

    def test_gitea_reports_one_full_asset_listing(self):
        items = [{"id": 11, "name": "one.bin", "size": 12}, {"id": 12, "name": "two.bin", "size": 8}]
        with patch.object(mirror, "commit_document", return_value={"tag_name": "dev-channel", "id": 7, "assets": items}), \
                patch.object(mirror, "read", return_value=json.dumps(items).encode()) as read:
            self.assertEqual(mirror.inventory("dev-channel"), {
                ("dev-channel", "one.bin"): [(11, 12)], ("dev-channel", "two.bin"): [(12, 8)]})
            read.assert_called_once()

    def test_https_transport_fallback_is_read_only_and_anonymous(self):
        url = "https://gitea.com/example"
        with patch.object(mirror, "response", side_effect=urllib.error.URLError("TLS")), \
                patch.object(mirror, "curl_public_read", return_value=b"metadata") as safe:
            self.assertEqual(mirror.read(url, limit=9), b"metadata")
            safe.assert_called_once_with(url, 9, False)
            with self.assertRaises(urllib.error.URLError):
                mirror.read(url, token="NeverForward")
            self.assertEqual(safe.call_count, 1)

    def test_anonymous_pinned_snapshot_retries_only_transport_failures(self):
        commit = "1" * 40
        root = f"{mirror.GITEA}/raw/commit/{commit}/"
        doc = {"version": "2026.12.23-dev.152", "contentHash": self.b, "filesFromGit": True,
               "sourceCommit": "2" * 40, "assets": [{"assetName": "part.bin", "size": 6, "sha256": self.a}]}
        data = json.dumps(doc).encode()
        sha = mirror.exact_sha(data)
        name = f"snapshot-{sha}.json"
        ref = {"assetName": name, "size": len(data), "sha256": sha,
               "version": doc["version"], "contentHash": doc["contentHash"]}
        channel = {"schemaVersion": 2, "snapshot": ref}
        raw = root + name
        api = f"{mirror.GT_API}/raw/{name}?ref={commit}"
        with patch.object(mirror, "response", return_value=io.BytesIO(data)) as get:
            normal = mirror.snapshot_assets(channel, root)
            get.assert_called_once_with(raw, token=None)
        for error in (urllib.error.HTTPError(raw, 502, "Bad Gateway", {}, None),
                      TimeoutError(), http.client.IncompleteRead(b"short")):
            with self.subTest(error=error), patch.object(mirror, "response", side_effect=[
                    error, io.BytesIO(data)]) as get, patch.object(mirror, "curl_public_read") as curl:
                self.assertEqual(mirror.snapshot_assets(channel, root), normal)
                self.assertEqual(get.call_args_list, [call(raw, token=None), call(api, token=None)])
                curl.assert_not_called()
        with patch.object(mirror, "response", side_effect=[io.BytesIO(data), TimeoutError(),
                                                           io.BytesIO(data)]) as get:
            self.assertEqual(mirror.snapshot_assets({**channel, "history": [ref]}, root), normal * 2)
            self.assertEqual(get.call_args_list[-1], call(api, token=None))
        for bad in (data[:-1], data[:-1] + b"!"):
            for replies in ([io.BytesIO(bad)], [TimeoutError(), io.BytesIO(bad)]):
                with patch.object(mirror, "response", side_effect=replies) as get:
                    with self.assertRaisesRegex(ValueError, "Bad immutable metadata"):
                        mirror.snapshot_assets(channel, root)
                    self.assertEqual(get.call_count, len(replies))
        with patch.object(mirror, "response", side_effect=[TimeoutError(), io.BytesIO(data)]):
            with self.assertRaisesRegex(ValueError, "does not match"):
                mirror.snapshot_assets({**channel, "snapshot": {**ref, "contentHash": self.a}}, root)
        with patch.object(mirror, "response", side_effect=TimeoutError()) as get:
            with self.assertRaises(TimeoutError):
                mirror.read(raw, token="NeverForward")
            get.assert_called_once_with(raw, token="NeverForward")

    def test_snapshot_api_is_scoped_and_fails_closed(self):
        name = f"snapshot-{self.a}.json"
        root = mirror.GITEA + "/raw/commit/" + "a" * 40 + "/"
        url = root + name
        for status in (401, 403, 404):
            with patch.object(mirror, "response", side_effect=urllib.error.HTTPError(
                    url, status, "not available", {}, None)) as get:
                with self.assertRaises(urllib.error.HTTPError):
                    mirror.read(url)
                get.assert_called_once_with(url, token=None)
        for document in (mirror.CHANNEL, mirror.INDEX):
            pinned = root + document
            api = f"{mirror.GT_API}/raw/{document}?ref=" + "a" * 40
            with patch.object(mirror, "response", side_effect=[
                    urllib.error.HTTPError(pinned, 502, "Bad Gateway", {}, None),
                    io.BytesIO(b'{"schemaVersion": 2}')]) as get:
                self.assertEqual(mirror.commit_document(pinned), {"schemaVersion": 2})
                self.assertEqual(get.call_args_list, [call(pinned, token=None), call(api, token=None)])
        for other in (root + "manifest-dev.json", root + mirror.INDEX + "/other",
                      mirror.GH_RAW + "a" * 40 + "/" + name,
                      mirror.GITEA + "/raw/branch/game-files/" + name, url + "?ref=main",
                      root + "../" + name, root + "other.json"):
            with patch.object(mirror, "response", side_effect=TimeoutError()) as get, \
                    patch.object(mirror, "curl_public_read", return_value=b"other"):
                self.assertEqual(mirror.read(other), b"other")
                get.assert_called_once_with(other, token=None)
        with patch.object(mirror, "response", side_effect=TimeoutError()) as get, \
                patch.object(mirror, "curl_public_read", side_effect=mirror.MetadataUnavailable()) as curl:
            with self.assertRaises(mirror.MetadataUnavailable):
                mirror.read(url, limit=100)
            self.assertEqual(get.call_count, 2)
            curl.assert_called_once_with(f"{mirror.GT_API}/raw/{name}?ref=" + "a" * 40, 100, False)

    def test_refuses_rollback_and_loss_of_old_catalog_identity(self):
        old = {"version": "2026.12.13-dev.147", "contentHash": self.a}
        new = {"version": "2026.12.14-dev.148", "contentHash": self.b}
        mirror.check_progression({"snapshot": new, "history": [old]}, {"snapshot": old})
        with self.assertRaisesRegex(ValueError, "does not preserve"):
            mirror.check_progression({"snapshot": new}, {"snapshot": old})
        with self.assertRaisesRegex(ValueError, "roll back"):
            mirror.check_progression({"snapshot": old}, {"snapshot": new})

    def test_fast_forward_and_bridges_preserve_all_three_roles(self):
        with tempfile.TemporaryDirectory() as path:
            repo = Path(path)
            mirror.git(repo, "init", "--bare", "--template=", "--initial-branch=parking")
            empty = mirror.git(repo, "write-tree")[1]
            flags = ("-c", "user.name=Hardcoon", "-c", "user.email=hardcoon@users.noreply.github.com")

            def commit(label, parent=None):
                args = ["commit-tree", empty, "-m", label]
                if parent:
                    args += ["-p", parent]
                return mirror.git(repo, *flags, *args)[1]

            old = commit("known game distribution commit")
            latest = commit("next game distribution commit", old)
            reserved = commit("reserved Gitea placeholder")
            source = commit("upstream optional or engine source")
            next_source = commit("next optional or engine source", source)
            self.assertEqual(mirror.strategy(repo, "game-files", latest, old), "fast-forward")
            with self.assertRaisesRegex(ValueError, "unrelated target history"):
                mirror.strategy(repo, "game-files", latest, reserved)
            with patch.dict(mirror.RESERVED, {"addons": reserved, "engine-source": reserved}):
                for branch in ("addons", "engine-source"):
                    self.assertEqual(mirror.strategy(repo, branch, source, reserved), "bridge")
                    bridge = mirror.make_bridge(repo, branch, source, reserved)
                    self.assertEqual(mirror.git(repo, "show", "-s", "--format=%P", bridge)[1], f"{reserved} {source}")
                    self.assertEqual(mirror.git(repo, "show", "-s", "--format=%T", bridge)[1], empty)
                    previous = (source, [reserved, source], empty)
                    self.assertEqual(mirror.strategy(repo, branch, next_source, bridge, previous), "bridge")
                    with self.assertRaisesRegex(ValueError, "tree diverges"):
                        mirror.strategy(repo, branch, next_source, bridge, (source, [reserved, source], "0" * 40))

    def test_apply_pushes_three_roles_atomically_to_a_disposable_repository(self):
        with tempfile.TemporaryDirectory() as path:
            local = Path(path) / "local.git"
            target = Path(path) / "target.git"
            source_repo = Path(path) / "source.git"
            for repo in (local, target, source_repo):
                repo.mkdir()
                mirror.git(repo, "init", "--bare", "--template=", "--initial-branch=parking")
            flags = ("-c", "user.name=Hardcoon", "-c", "user.email=hardcoon@users.noreply.github.com")
            for setting in ("uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"):
                mirror.git(source_repo, "config", setting, "true")

            def commit(label, parent=None):
                content = Path(path) / "fixture"
                content.write_bytes(label.encode())
                blob = mirror.git(source_repo, "hash-object", "-w", str(content))[1]
                mirror.git(source_repo, "update-index", "--add", "--cacheinfo", f"100644,{blob},fixture.txt")
                tree = mirror.git(source_repo, "write-tree")[1]
                args = ["commit-tree", tree, "-m", label]
                if parent:
                    args += ["-p", parent]
                return mirror.git(source_repo, *flags, *args)[1]

            target_heads = {branch: commit("old " + branch) for branch in mirror.BRANCHES}
            sources = {branch: commit("upstream " + branch, target_heads[branch] if branch == "game-files" else None)
                       for branch in mirror.BRANCHES}
            mirror.git(source_repo, "push", str(target),
                       *(f"{sha}:refs/heads/{name}" for name, sha in target_heads.items()))
            mirror.git(local, "remote", "add", "source", source_repo.as_uri())
            mirror.git(local, "config", "remote.source.promisor", "true")
            for name, sha in sources.items():
                mirror.git(source_repo, "update-ref", f"refs/heads/{name}", sha)
            mirror.git(local, "-c", "protocol.version=2", "fetch", "--no-tags", "--filter=tree:0", "source",
                       *(f"refs/heads/{name}:refs/source/{name}" for name in sources))
            plan = {"source": sources, "targetBefore": target_heads,
                    "operations": {"game-files": "fast-forward", "addons": "bridge", "engine-source": "bridge"},
                    "releaseGate": {"blocked": [], "verifyOnApply": [], "retained": []}}
            real_git = mirror.git
            real_heads = mirror.heads

            def local_git(repo, *args, **kwargs):
                if args[0] == "push":
                    self.assertIn("--atomic", args)
                kwargs.pop("auth", None)
                return real_git(repo, *args, **kwargs)

            def local_heads(repo, url):
                return sources if url == mirror.ORIGIN else real_heads(repo, url)

            identity = {"login": "hardcoon", "id": 239339}
            destination = {"owner": identity, "full_name": "hardcoon/chronicles-of-pripyat-ixray-downloads",
                           "permissions": {"push": True}}
            with patch.object(mirror, "TARGET", str(target)), patch.object(mirror, "git", side_effect=local_git), \
                    patch.object(mirror, "heads", side_effect=local_heads), patch.object(mirror, "inventory", return_value={}), \
                    patch.object(mirror, "commit_document", side_effect=[identity, destination]), \
                    patch.dict(mirror.os.environ, {"GITEA_TOKEN": "fixture"}):
                result = mirror.apply(local, plan)
            self.assertEqual(real_heads(local, str(target)), result)
            self.assertEqual(result["game-files"], sources["game-files"])
            for branch in ("engine-source", "addons"):
                self.assertEqual(real_git(target, "show", "-s", "--format=%P", result[branch])[1],
                                 f"{target_heads[branch]} {sources[branch]}")
            for branch in mirror.BRANCHES:
                self.assertEqual(real_git(target, "show", f"refs/heads/{branch}:fixture.txt")[1],
                                 "upstream " + branch)


if __name__ == "__main__":
    unittest.main()
