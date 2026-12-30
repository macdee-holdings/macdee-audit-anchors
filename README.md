# MacDee Sales audit anchors

One small file per environment per day (`anchors/<environment>/<YYYY-MM-DD>.json`), written only
by the `publish-anchor` job after a clean audit verification. Each anchor records the last sealed
audit row and its hash, and the SHA-256 of the previous anchor, so the anchors form their own chain.
They contain no personal data.

This repository is append-only: force pushes and deletion are blocked. Every push is emailed to the
owner. To check everything independently, see the instructions at the top of `verify-anchors.mjs`.

The source of these two files is kept in the application repository (`anchors-repo/`).
