"""Audit public Flowlyt images; only an authenticated maintainer can request deletion."""

import argparse
import hashlib
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from urllib.request import Request, urlopen

REPO = "harekrishnarai/flowlyt"
VERSIONS = "users/harekrishnarai/packages/container/flowlyt/versions"


def inventory():
    pages = json.loads(subprocess.check_output([
        "gh", "api", "--paginate", "--slurp", f"{VERSIONS}?per_page=100"
    ]))
    versions = {v["name"]: v for page in pages for v in page}
    if not any("latest" in v["metadata"]["container"]["tags"] for v in versions.values()):
        raise RuntimeError("Cannot identify the latest image; refusing cleanup")
    return versions


def manifests(versions):
    with urlopen(f"https://ghcr.io/token?service=ghcr.io&scope=repository:{REPO}:pull", timeout=30) as response:
        token = json.load(response)["token"]

    def fetch(digest):
        request = Request(f"https://ghcr.io/v2/{REPO}/manifests/{digest}", headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json",
        })
        with urlopen(request, timeout=30) as response:
            raw = response.read()
        if "sha256:" + hashlib.sha256(raw).hexdigest() != digest:
            raise RuntimeError(f"Digest mismatch: {digest}")
        return json.loads(raw)

    with ThreadPoolExecutor(max_workers=5) as pool:
        return dict(zip(versions, pool.map(fetch, versions)))


def candidates(versions, docs, cutoff):
    # Untagged platform images and BuildKit attestations belong to a parent index.
    pending = []
    for digest, version in versions.items():
        doc = docs[digest]
        layers = doc.get("layers", [])
        build = doc.get("manifests") or (layers and all(
            layer["mediaType"].startswith("application/vnd.oci.image.layer.") or
            layer.get("annotations", {}).get("in-toto.io/predicate-type", "").startswith((
                "https://slsa.dev/provenance/", "https://spdx.dev/Document"
            )) for layer in layers
        ))
        if (version["metadata"]["container"]["tags"] or version["updated_at"] >= cutoff
                or not build or "subject" in doc or "artifactType" in doc):
            pending.append(digest)
    keep = set()
    while pending:
        digest = pending.pop()
        if digest in keep:
            continue
        keep.add(digest)
        doc = docs[digest]
        pending.extend(child["digest"] for child in doc.get("manifests", []))
        if "subject" in doc:
            pending.append(doc["subject"]["digest"])
    return sorted(versions.keys() - keep, key=lambda d: ("manifests" not in docs[d], d))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--delete", action="store_true", help="Remove reviewed orphans older than 30 days")
    args = parser.parse_args()
    versions = inventory()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    stale = candidates(versions, manifests(versions), cutoff)
    print(f"{len(versions)} versions, {len(stale)} orphan candidates older than 30 days")
    for digest in stale:
        print(versions[digest]["id"], digest)
    if not args.delete or not stale:
        return
    if subprocess.check_output(["gh", "api", "user", "--jq", ".login"], text=True).strip() != REPO.split("/")[0]:
        raise RuntimeError("Run cleanup as the package owner")
    if inventory() != versions:
        raise RuntimeError("Package changed during inspection; repeat the audit")
    for digest in stale:
        path = f'user/packages/container/flowlyt/versions/{versions[digest]["id"]}'
        current = json.loads(subprocess.check_output(["gh", "api", path]))
        if current["name"] != digest or current["metadata"]["container"]["tags"]:
            raise RuntimeError(f"Package version changed: {digest}")
        subprocess.run(["gh", "api", "-X", "DELETE", path], check=True)
        print(f"Removed {digest}", flush=True)


if __name__ == "__main__":
    main()
