"""Plan or explicitly apply Git-only IX-Ray V2 mirroring. Never writes Release assets."""

import argparse
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BRANCHES = ("engine-source", "addons", "game-files")
ORIGIN = "https://github.com/hardcoon/chronicles-of-pripyat-ixray.git"
GITEA = "https://gitea.com/hardcoon/chronicles-of-pripyat-ixray-downloads"
TARGET = GITEA + ".git"
GH_RAW = "https://raw.githubusercontent.com/hardcoon/chronicles-of-pripyat-ixray/"
GT_API = "https://gitea.com/api/v1/repos/hardcoon/chronicles-of-pripyat-ixray-downloads"
OWNER = "Hardcoon <hardcoon@users.noreply.github.com>"
RESERVED = {
    "engine-source": "489a60b725255ad6b0057328ce2a59347b948618",
    "addons": "b9b3462a11080477c77a2288bfd2c61af702abf1",
}
BASE_TAG, ADDON_TAG = "dev-channel", "chronicles_addon"
CHANNEL, INDEX = "manifest-dev-v2.json", "chronicles_addon/index.json"
HASH = re.compile(r"[0-9a-f]{64}")
OID = re.compile(r"[0-9a-f]{40}")
GITEA_METADATA = re.compile(
    re.escape(GITEA) + r"/raw/commit/([0-9a-f]{40})/"
    + rf"(snapshot-{HASH.pattern}\.json|{re.escape(CHANNEL)}|{re.escape(INDEX)})"
)
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,199}")
DEV_VERSION = re.compile(r"[0-9]{4}\.[0-9]{2}\.[0-9]{2}-dev\.([1-9][0-9]*)")


class MetadataUnavailable(RuntimeError):
    pass


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def exact_sha(data):
    return hashlib.sha256(data).hexdigest()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def response(url, *, token=None):
    headers = {"User-Agent": "IXRay-V2-Mirror", "Cache-Control": "no-cache"}
    if token:
        need(url.startswith("https://gitea.com/api/v1/"), "Token outside Gitea API scope")
        headers["Authorization"] = "token " + token
    opener = urllib.request.build_opener(NoRedirect()) if token else urllib.request.build_opener()
    stream = opener.open(urllib.request.Request(url, headers=headers), timeout=40)
    if urllib.parse.urlsplit(stream.geturl()).scheme != "https":
        stream.close()
        raise ValueError("Non-HTTPS asset redirect")
    return stream


def read(url, *, limit=64 * 1024**2, optional=False, token=None):
    try:
        with response(url, token=token) as stream:
            data = stream.read(limit + 1)
    except urllib.error.HTTPError as error:
        if optional and error.code == 404:
            return None
        if token or error.code < 500:
            raise
        data = retry_public_read(url, limit, optional)
    except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.IncompleteRead):
        if token:
            raise
        data = retry_public_read(url, limit, optional)
    if data is None:
        return None
    need(len(data) <= limit, "Metadata exceeds size limit")
    return data


def retry_public_read(url, limit, optional):
    # Gitea's web raw endpoint can return 502 even for the channel and catalog.
    # Only retry this exact repository and immutable path via its public API.
    match = GITEA_METADATA.fullmatch(url)
    if match and not optional:
        commit, name = match.groups()
        print(f"Retrying Gitea metadata via API: {commit}/{name}", file=sys.stderr)
        # This URL cannot match GITEA_METADATA. Both routes use the same
        # document validation, including snapshot size and SHA-256 checks.
        return read(f"{GT_API}/raw/{name}?ref={commit}", limit=limit)
    return curl_public_read(url, limit, optional)


def curl_public_read(url, limit, optional):
    # Some Windows TLS stacks fail on the public CDN redirect. Keep HTTPS
    # validation in both transports and never hand curl an API credential.
    proc = subprocess.run(
        ["curl", "--silent", "--show-error", "--fail", "--location", "--proto", "=https",
         "--proto-redir", "=https", "--retry", "2", "--retry-delay", "1",
         "--connect-timeout", "15", "--max-time", "75", "--max-filesize", str(limit),
         "--write-out", "\n%{http_code}", url],
        capture_output=True, timeout=100,
    )
    body, _, code = proc.stdout.rpartition(b"\n")
    if optional and code == b"404":
        return None
    if proc.returncode or code != b"200":
        raise MetadataUnavailable(f"Public metadata download failed ({code.decode(errors='replace')}): {url}")
    return body


def commit_document(url, sha=None, size=None, *, optional=False, token=None):
    data = read(url, optional=optional, token=token)
    if data is None:
        return None
    if sha is not None:
        need(len(data) == size and exact_sha(data) == sha, f"Bad immutable metadata: {url}")
    result = json.loads(data)
    need(isinstance(result, dict), f"Invalid metadata: {url}")
    return result


def spec(row, tag):
    name, size, sha = row["assetName"], row["size"], row["sha256"]
    need(isinstance(name, str) and NAME.fullmatch(name) and not name.endswith("."), "Invalid asset name")
    need(type(size) is int and size > 0 and isinstance(sha, str) and HASH.fullmatch(sha), f"Invalid asset {name}")
    return tag, name, size, sha


def physical(logical, parts, tag):
    asset = spec(logical, tag)
    if not parts:
        return [asset]
    offset = 0
    result = []
    for row in parts:
        item = spec(row, tag)
        need(type(row.get("offset")) is int and row["offset"] == offset, f"Noncontiguous parts for {asset[1]}")
        offset += item[2]
        result.append(item)
    need(offset == asset[2], f"Wrong total length for {asset[1]}")
    return result


def fold_assets(rows):
    combined = {}
    for tag, name, size, sha in rows:
        key = tag, name
        need(key not in combined or combined[key] == (size, sha), f"Conflicting release object {tag}/{name}")
        combined[key] = size, sha
    return combined


def snapshot_assets(channel, raw_root):
    need(channel["schemaVersion"] == 2, "Wrong game-files channel schema")
    rows = []
    versions = [channel["snapshot"], *channel.get("history", [])]
    for ref in versions:
        _, name, size, sha = spec(ref, BASE_TAG)
        need(name == f"snapshot-{sha}.json", "The snapshot is not named by its SHA-256")
        snapshot = commit_document(raw_root + name, sha, size)
        need(snapshot["version"] == ref["version"] and snapshot["contentHash"] == ref["contentHash"]
             and snapshot["filesFromGit"] and OID.fullmatch(snapshot["sourceCommit"]), "Snapshot does not match the channel")
        for asset in snapshot["assets"]:
            rows.extend(physical(asset, asset.get("mirrorParts"), BASE_TAG))
    return rows


def addon_assets(catalog):
    need(catalog["schemaVersion"] == 1, "Wrong addon catalogue schema")
    return [asset for addon in catalog["addons"]
            for asset in physical(addon["package"], addon.get("parts"), ADDON_TAG)]


def base_assets(manifest):
    segmented = {item["assetName"]: item for item in
                 manifest.get("mirrorTransport", {}).get("segmentedAssets", [])}
    rows = []
    for package in [*manifest["fullPackages"], *manifest["initialPackages"]]:
        existing = segmented.get(package["assetName"])
        if existing:
            need(spec(existing, BASE_TAG) == spec(package, BASE_TAG), "Base transport changes a logical ZIP")
        rows.extend(physical(package, existing["parts"] if existing else None, BASE_TAG))
    return rows


def inventory(tag):
    release = commit_document(f"{GT_API}/releases/tags/{tag}")
    need(release["tag_name"] == tag and not release.get("draft"), f"Wrong target Release for {tag}")
    rows = json.loads(read(f"{GT_API}/releases/{release['id']}/assets", limit=16 * 1024**2))
    need(isinstance(rows, list) and len(rows) == len(release["assets"]), "Incomplete Gitea asset inventory")
    result = {}
    for row in rows:
        name, size, identity = row["name"], row["size"], row["id"]
        # This Gitea endpoint returns the full list and ignores page/limit.
        # Duplicates are only a blocker for names selected by our plan.
        result.setdefault((tag, name), []).append((identity, size))
    need({row["id"] for row in rows} == {row["id"] for row in release["assets"]},
         "Gitea Release asset identities changed while planning")
    return result


def certify_required(required, trusted, available, always_verify):
    blocked, verify, retained = [], [], []
    for (tag, name), (size, sha) in sorted(required.items()):
        candidates = available.get((tag, name), [])
        if len(candidates) != 1 or candidates[0][1] != size:
            blocked.append({"tag": tag, "name": name, "size": size, "sha256": sha,
                            "actualSizes": [row[1] for row in candidates]})
        else:
            row = {"tag": tag, "name": name, "size": size, "sha256": sha, "id": candidates[0][0]}
            if (tag, name) in always_verify or trusted.get((tag, name)) != (size, sha):
                verify.append(row)
            else:
                retained.append(row)
    return blocked, verify, retained


def release_url(tag, name):
    return f"{GITEA}/releases/download/{tag}/{urllib.parse.quote(name, safe='')}"


def check_progression(source, target):
    new, old = source["snapshot"], target["snapshot"]
    new_number, old_number = (DEV_VERSION.fullmatch(row["version"]) for row in (new, old))
    need(new_number is not None and old_number is not None, "A game release has an invalid dev number")
    n, o = int(new_number[1]), int(old_number[1])
    need(n >= o and (n != o or new == old), "Source would roll back or rewrite the installed game version")
    if n > o:
        need(old in source.get("history", []), "The source does not preserve the old target game version in history")


def release_gate(source, target):
    gh_game = GH_RAW + source["game-files"] + "/"
    gt_game = GITEA + "/raw/commit/" + target["game-files"] + "/"
    current = commit_document(gh_game + CHANNEL)
    existing = commit_document(gt_game + CHANNEL)
    check_progression(current, existing)
    launcher, base = current["launcherUpdate"], current["bootstrap"]
    pin = base["gitea"]
    alias = spec(pin, BASE_TAG)
    need(alias[1] == f"bootstrap-{alias[3]}.json", "The fast install base is not immutable")
    rows = snapshot_assets(current, gh_game)
    trusted = snapshot_assets(existing, gt_game)
    available = inventory(BASE_TAG) | inventory(ADDON_TAG)
    if len(available.get(alias[:2], [])) == 1 and available[alias[:2]][0][1] == alias[2]:
        frozen = commit_document(release_url(BASE_TAG, alias[1]), alias[3], alias[2])
        need(frozen["version"] == base["snapshot"]["version"] and
             frozen["contentHash"] == base["snapshot"]["contentHash"], "Fast-base version/content mismatch")
        rows.extend(base_assets(frozen))
        try:
            retained_v1 = commit_document(release_url(BASE_TAG, "manifest-dev.json"), optional=True)
        except (urllib.error.URLError, MetadataUnavailable):
            retained_v1 = None
        if retained_v1 is not None:
            trusted.extend(base_assets(retained_v1))
    else:
        # A missing immutable base is an explicit blocker below. Do not fetch
        # a legacy mutable manifest to pretend the required alias is present.
        frozen = None
    current_addons = commit_document(GH_RAW + source["addons"] + "/" + INDEX)
    rows.extend(addon_assets(current_addons))
    # The retained legacy catalogue attests to the existing optional packages.
    try:
        retained_addons = commit_document(release_url(ADDON_TAG, "index.json"), optional=True)
    except (urllib.error.URLError, MetadataUnavailable):
        retained_addons = None
    if retained_addons is not None:
        trusted.extend(addon_assets(retained_addons))
    gt_current = commit_document(GITEA + "/raw/commit/" + target["addons"] + "/" + INDEX)
    for tag, name, size, sha in addon_assets(gt_current):
        # A newer live branch may deliberately supersede a legacy record, but
        # immutable package filenames must never change identity.
        trusted.append((tag, name, size, sha))
    launcher_asset = spec(launcher, BASE_TAG)
    need(launcher_asset[1] == "ChroniclesLauncher.exe", "Unexpected launcher asset in the V2 channel")
    rows.extend((alias, launcher_asset))
    required = fold_assets(rows)
    blocked, verify, retained = certify_required(required, fold_assets(trusted), available,
                                                 {alias[:2], launcher_asset[:2]})
    if frozen is None:
        need(any(row["name"] == alias[1] for row in blocked), "Published bootstrap alias is unavailable by name")
    return {"required": len(required), "blocked": blocked, "verifyOnApply": verify, "retained": retained,
            "game": current["snapshot"]["version"], "launcher": launcher["version"]}


def git(repo, *args, auth=None, ok=(0,), binary=False):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "GCM_"))
           and k not in {"GITHUB_TOKEN", "GITEA_TOKEN"}}
    env.update(GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="never")
    if auth is not None:
        import base64
        secret = base64.b64encode(("hardcoon:" + auth).encode()).decode()
        env.update(GIT_CONFIG_COUNT="2",
                   GIT_CONFIG_KEY_0=f"http.{TARGET}.extraHeader", GIT_CONFIG_VALUE_0="",
                   GIT_CONFIG_KEY_1=f"http.{TARGET}.extraHeader",
                   GIT_CONFIG_VALUE_1="Authorization: Basic " + secret)
    proc = subprocess.run(["git", "-C", str(repo), "-c", "credential.helper=", "-c",
                           "http.followRedirects=false", *args], env=env, capture_output=True, timeout=1800)
    if proc.returncode not in ok:
        # Do not print transport output for authenticated commands.
        err = proc.stderr.decode(errors="replace")
        status = re.search(r"HTTP (?:[45][0-9]{2})\b", err, re.I)
        if auth is None:
            diagnostic = ": " + err[-600:].strip()
        elif status:
            diagnostic = ": " + status.group(0)
        elif "does not support --atomic" in err:
            diagnostic = ": target does not support --atomic"
        else:
            diagnostic = ""
        raise ValueError(f"Git {args[0]} failed ({proc.returncode}){diagnostic}")
    return proc.returncode, proc.stdout if binary else proc.stdout.decode().strip()


def heads(repo, url):
    _, text = git(repo, "ls-remote", "--heads", "--refs", url, *(f"refs/heads/{b}" for b in BRANCHES))
    result = {}
    for line in text.splitlines():
        sha, ref = line.split()
        branch = ref.removeprefix("refs/heads/")
        need(OID.fullmatch(sha) and branch in BRANCHES and branch not in result, "Invalid remote branch list")
        result[branch] = sha
    need(set(result) == set(BRANCHES), "Expected all three distribution branches")
    return result


def strategy(repo, branch, source, target, prior_bridge=None):
    if source == target:
        return "unchanged"
    ancestor = lambda prev: git(repo, "merge-base", "--is-ancestor", prev, source, ok=(0, 1, 128))[0] == 0
    if ancestor(target):
        return "fast-forward"
    if branch != "game-files" and target == RESERVED.get(branch):
        return "bridge"
    if branch != "game-files" and prior_bridge:
        marker, parents, tree = prior_bridge
        need(OID.fullmatch(marker) and len(parents) == 2 and parents[1] == marker and ancestor(marker),
             f"Untrusted previous {branch} bridge")
        need(git(repo, "show", "-s", "--format=%T", marker)[1] == tree, f"Previous {branch} bridge tree diverges")
        return "bridge"
    raise ValueError(f"{branch} has unrelated target history; no forced update is permitted")


def read_bridge(target):
    row = commit_document(f"{GT_API}/git/commits/{target}")
    commit = row["commit"]
    for identity in ("author", "committer"):
        person = commit[identity]
        need(person["name"] == "Hardcoon" and person["email"] == "hardcoon@users.noreply.github.com",
             "Previous bridge author/committer differs")
    hits = re.findall(r"^IXRAY-Source-Commit: ([0-9a-f]{40})$", commit["message"], re.M)
    need(row["sha"] == target and len(hits) == 1, "Missing trusted previous bridge marker")
    return hits[0], [p["sha"] for p in row["parents"]], commit["tree"]["sha"]


def make_bridge(repo, branch, source, target):
    identity_flags = ("-c", "user.name=Hardcoon", "-c", "user.email=hardcoon@users.noreply.github.com",
                      "-c", "commit.gpgsign=false")
    for var in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
        need(git(repo, *identity_flags, "var", var)[1].startswith(OWNER + " "), "Wrong bridge Git identity")
    tree = git(repo, "show", "-s", "--format=%T", source)[1]
    commit = git(repo, *identity_flags, "commit-tree", tree, "-p", target, "-p", source, "-m",
                 f"Mirror {branch} without replacing Gitea history\n\nIXRAY-Source-Commit: {source}")[1]
    expected = f"{target} {source}\n{OWNER}\n{OWNER}\n{tree}"
    need(git(repo, "show", "-s", "--format=%P%n%an <%ae>%n%cn <%ce>%n%T", commit)[1] == expected,
         "Invalid bridge parents, identity or tree")
    return commit


def verify_remote_asset(item):
    state, size = hashlib.sha256(), 0
    with response(release_url(item["tag"], item["name"])) as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            size += len(block)
            need(size <= item["size"], "Oversized Gitea release object")
            state.update(block)
    need(size == item["size"] and state.hexdigest() == item["sha256"], f"Invalid Gitea asset: {item['name']}")


def make_plan(repo):
    source, target = heads(repo, ORIGIN), heads(repo, TARGET)
    git(repo, "remote", "add", "source", ORIGIN)
    git(repo, "config", "remote.source.promisor", "true")
    git(repo, "-c", "protocol.version=2", "fetch", "--no-tags", "--filter=tree:0", "source",
        *(f"refs/heads/{branch}:refs/source/{branch}" for branch in BRANCHES))
    operations = {}
    for branch in BRANCHES:
        s, t = source[branch], target[branch]
        need(git(repo, "rev-parse", f"refs/source/{branch}")[1] == s, "GitHub refs changed while planning")
        if branch != "game-files" and t not in (s, RESERVED[branch]) and \
                git(repo, "merge-base", "--is-ancestor", t, s, ok=(0, 1, 128))[0] != 0:
            bridge = read_bridge(t)
        else:
            bridge = None
        operations[branch] = strategy(repo, branch, s, t, bridge)
    return {"source": source, "targetBefore": target, "operations": operations,
            "releaseGate": release_gate(source, target)}


def require_gitea_owner(token):
    need(re.fullmatch(r"[A-Za-z0-9._~-]+", token), "Gitea credential unavailable")
    limited_identity = False
    try:
        me = commit_document("https://gitea.com/api/v1/user", token=token)
    except urllib.error.HTTPError as error:
        try:
            message = json.loads(error.read()).get("message", "")
        except (ValueError, AttributeError):
            message = ""
        if error.code != 403 or "required=[read:user]" not in message:
            raise
        # Equivalent to the established Release workflow's check for a
        # repository-scoped token: don't relax permissions or copy credentials.
        me = commit_document("https://gitea.com/api/v1/users/hardcoon")
        limited_identity = True
    repo_info = commit_document(GT_API, token=token)
    need((me["login"], me["id"]) == ("hardcoon", 239339)
         and (repo_info["owner"]["login"], repo_info["owner"]["id"]) == ("hardcoon", 239339)
         and repo_info["full_name"] == "hardcoon/chronicles-of-pripyat-ixray-downloads"
         and repo_info["permissions"]["push"], "Wrong Gitea account or no push rights")
    if limited_identity:
        collaborators = json.loads(read(f"{GT_API}/collaborators", token=token))
        need(repo_info["permissions"].get("admin") is True and collaborators == [],
             "Repository-only token is not proven to be exclusive Hardcoon admin")
    return me


def plan_bytes(plan):
    return (json.dumps(plan, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def apply(repo, plan):
    assets = plan["releaseGate"]
    need(not assets["blocked"], "Stage and verify the missing Gitea Release assets first")
    token = os.environ.get("GITEA_TOKEN", "")
    require_gitea_owner(token)
    for item in assets["verifyOnApply"]:
        verify_remote_asset(item)
    need(heads(repo, ORIGIN) == plan["source"] and heads(repo, TARGET) == plan["targetBefore"],
         "Remote refs moved since audit")
    args = []
    published = {}
    for branch in BRANCHES:
        source, target = plan["source"][branch], plan["targetBefore"][branch]
        action = plan["operations"][branch]
        if action == "unchanged":
            published[branch] = target
            continue
        if action == "bridge":
            git(repo, "fetch", "--no-tags", "--filter=blob:none", TARGET, f"refs/heads/{branch}")
            need(git(repo, "rev-parse", "FETCH_HEAD")[1] == target, "Gitea target changed during bridge fetch")
            desired = make_bridge(repo, branch, source, target)
        else:
            desired = source
        git(repo, "merge-base", "--is-ancestor", target, desired)
        published[branch] = desired
        args += [f"--force-with-lease=refs/heads/{branch}:{target}", f"{desired}:refs/heads/{branch}"]
    if args:
        leases, refspecs = args[::2], args[1::2]
        fresh_assets = inventory(BASE_TAG) | inventory(ADDON_TAG)
        for item in assets["verifyOnApply"] + assets["retained"]:
            need(fresh_assets.get((item["tag"], item["name"])) == [(item["id"], item["size"])],
                 f"Gitea asset identity moved before the publish step: {item['name']}")
        git(repo, "push", "--atomic", "--porcelain", "--no-follow-tags", *leases, TARGET, *refspecs, auth=token)
    need(heads(repo, TARGET) == published, "Published Gitea refs differ from the approved mirror")
    return published


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan-out", type=Path)
    parser.add_argument("--apply-approved-sha256")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ixray-v2-branch-mirror-") as path:
        repo = Path(path)
        git(repo, "init", "--bare", "--template=", "--initial-branch=parking")
        plan = make_plan(repo)
        data = plan_bytes(plan)
        digest = exact_sha(data)
        if args.plan_out:
            with args.plan_out.open("xb") as file:
                file.write(data)
        result = {"planSha256": digest, **plan}
        if args.apply_approved_sha256:
            need(args.apply_approved_sha256 == digest, "The current plan differs from the manually reviewed plan")
            result["published"] = apply(repo, plan)
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
