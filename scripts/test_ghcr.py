import unittest

from ghcr import candidates


class RetentionTest(unittest.TestCase):
    def test_preserves_release_graph_recent_builds_and_signatures(self):
        image = {"layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"}]}
        docs = {
            "release": {"manifests": [{"digest": "platform"}, {"digest": "sbom"}]},
            "platform": image,
            "sbom": {"layers": [{"mediaType": "application/vnd.in-toto+json", "annotations": {
                "in-toto.io/predicate-type": "https://spdx.dev/Document"}}]},
            "signature": {"subject": {"digest": "signed"}},
            "signed": image,
            "new": {"manifests": [{"digest": "pending"}]},
            "pending": image,
            "old": {"manifests": [{"digest": "platform"}, {"digest": "orphan"}]},
            "orphan": image,
            "unknown": {"layers": [{"mediaType": "application/octet-stream"}]},
        }
        versions = {key: {"metadata": {"container": {"tags": ["2.2.0"] if key == "release" else []}},
                          "updated_at": "2026-07-01" if key == "new" else "2026-05-01"} for key in docs}
        self.assertEqual(candidates(versions, docs, "2026-07-01"), ["old", "orphan"])
