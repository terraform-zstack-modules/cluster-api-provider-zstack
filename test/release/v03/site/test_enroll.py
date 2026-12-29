"""Synthetic identity and rotation response guards. Never connects to Kubernetes."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from credentials import propose, render
from enroll import boundaries, observer_scope, request_or_check
from rotate import refresh


class BindingTests(unittest.TestCase):
    def test_approval_substitution(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "private"
            subjects = propose()
            render(root, "10.1.1.1", "10.2.2.2", subjects)
            with patch("enroll.call") as call, self.assertRaises(ValueError):
                request_or_check("", root, "owner", subjects["foreign"], "preflight-submit")
            call.assert_not_called()

    def test_scope(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with patch("enroll.api") as api:
                api.return_value = {"status": {"allowed": True}}
                with self.assertRaises(ValueError):
                    boundaries("10.1.1.1", root, "protected")
                self.assertEqual(api.call_count, 3)
                self.assertFalse((root / "boundaries.json").exists())

    def test_observer(self):
        ok = dict(items=[dict(metadata=dict(name="capz-member-evidence", uid="uid"))])
        denied = dict(reason="Forbidden")
        no = dict(status=dict(allowed=False))
        responses = [ok] + [denied]*4 + [no]*4
        with patch("enroll.api", side_effect=responses) as call:
            observer_scope("10.1.1.1", "", "protected", "", "uid")
            self.assertIn("fieldSelector=metadata.name%3Dcapz-member-evidence", call.call_args_list[0].args[2])
            self.assertTrue(all(c.kwargs["expected"] == 403 for c in call.call_args_list[1:5]))
        for i in range(len(responses)):
            wrong = responses.copy()
            wrong[i] = [dict(items=[]), dict(reason="Unexpected"), dict(status=dict(allowed=True))][0 if not i else 1 if i < 5 else 2]
            with patch("enroll.api", side_effect=wrong), self.assertRaises(ValueError):
                observer_scope("10.1.1.1", "", "protected", "", "uid")

    def test_cas(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            site = dict(Namespace="site", SystemUID="control", Server="10.0.0.2")
            (root / "management.ca").write_bytes(b"synthetic")
            digest = "sha256:" + hashlib.sha256(b"synthetic").hexdigest()
            cfg = dict(Management=dict(systemUID="control", server="https://10.0.0.2:6443", caSHA256=digest),
                       Site=dict(Scope=dict(Namespace="tenant")), EnrollmentUID="original",
                       SubmitName="submit", SubmitUID="a", ScaleName="scale", ScaleUID="b")
            with patch("rotate.call") as call, patch("rotate.token", return_value="synthetic"), patch(
                    "rotate.identity", return_value="listener"):
                call.return_value = b"secret 1"
                refresh("", root, site, cfg, root / "first", {})
                original = json.loads((root / "first" / "receipt.json").read_bytes())
                call.return_value = b"secret 2"
                refresh("", root, site, cfg, root / "next", original)
                ops = call.call_args.kwargs["document"]
                self.assertEqual([o["op"] for o in ops], ["test", "test", "replace"])
                self.assertEqual([o["value"] for o in ops[:2]], ["secret", "1"])
                self.assertEqual(set(ops[2]["value"]), {"submit.token", "scale.token"})
                cfg["EnrollmentUID"] = "replacement"
                with self.assertRaises(ValueError):
                    refresh("", root, site, cfg, root / "last", original)
                self.assertEqual(call.call_count, 2)


if __name__ == "__main__":
    unittest.main()
