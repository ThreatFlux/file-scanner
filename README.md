Images for ThreatFlux/file-scanner#368: client-visible DELETE behavior when the session store's delete fails. Produced by `demo.rs` against main's vendored rmcp 3.17.0 and the PR head's vendored rmcp 3.17.1, with a local mock store and synthetic data. Delete this branch after #368 merges.

`stale-worker-*.png` show the response when a terminated worker stays registered through the retry window, produced by `stale-worker-demo.rs` against main (vendored rmcp 3.17.0; the main build drops the `is_session_gone` override, which 3.17.0 lacks), the PR's previous head c580b63 and its head 2dca997.

`delete-wait-*.png` and `first-restore-*.png` compare heads 2dca997 and 00f487c, produced by `delete-wait-demo.rs` and `first-restore-demo.rs`.

`final-check-*.png` compare heads 00f487c and 9bfd75e, produced by `final-check-demo.rs`.

`restore-count-*.png` compare heads 9bfd75e and 69be9e3, produced by `restore-count-demo.rs`.

`unavailable-message-*.png` compare heads 69be9e3 and d3a25a4, produced by `restore-count-demo.rs`.

`overlap-*.png` compare heads d3a25a4 and cd819f8, produced by `overlap-demo.rs`.

`restore-miss-*.png` compare heads cd819f8 and 487059b, produced by `restore-miss-demo.rs`.

`replacement-*.png` compare heads 487059b and 92ee400, produced by `replacement-demo.rs`.

`lookup-*.png` compare heads 92ee400 and 42c04f3, produced by `lookup-demo.rs`.
