---
name: deploy-verify
description: Verify a release image before it ships. Use when the user asks to check a release.
---

# Verify a deployment

1. Run the smoke tests against the release image.
2. Compare the image digest with the build log.
3. If anything is missing, run the skill deploy-prepare again.
