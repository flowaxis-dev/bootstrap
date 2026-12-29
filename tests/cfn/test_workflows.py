"""The flow opens pull requests that the review has to accept, so both come from the same commit of Core."""
from pathlib import Path
import re
import unittest

import yaml

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github/workflows"


class WorkflowTests(unittest.TestCase):
    def test_flow_and_review_use_the_same_core(self):
        pins = [re.search(rf"flowaxis-dev/core/.github/workflows/{name}@([0-9a-f]{{40}}) # v", (WORKFLOWS / caller).read_text())
                for caller, name in (("release-flow.yml", "flow.yml"), ("check.yml", "review.yml"))]
        self.assertTrue(all(pins))
        self.assertEqual(pins[0][1], pins[1][1])

    def test_the_release_watches_the_access_stack(self):
        inputs = yaml.safe_load((WORKFLOWS / "release-flow.yml").read_text())["jobs"]["flow"].get("with", {})
        self.assertEqual(inputs, {"app-client-id": "${{ vars.FLOW_APP_CLIENT_ID }}", "access-template": "cfn/access/bootstrap-access.yaml"})
        self.assertTrue((WORKFLOWS.parents[1] / inputs["access-template"]).is_file())


if __name__ == "__main__":
    unittest.main()
