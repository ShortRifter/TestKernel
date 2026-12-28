# FT8006P panel wake regression

The candidate panel-reset GPIO ownership fix is tracked in PR #3.

## CI validation

This document is updated with the PR so GitHub emits a pull-request synchronize event and runs the A20s kernel workflow. The build must compile the kernel against the existing A20s configuration before this change is considered validated.

The host-side regression check is `check-ft-panel-reset-cleanup.py`; it verifies that repeated panel reset callbacks do not request an already-owned reset GPIO and that request failures unwind acquired GPIO resources.

## Device validation

A successful CI build does not prove the physical panel variant or confirm that the device wakes correctly. Confirm the panel name from the device tree or runtime logs, then test repeated screen-off/screen-on cycles on the Galaxy A20s. In particular, verify that the first power-button press restores the display without requiring a second press.
