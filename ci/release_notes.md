# Bug Fixes

* **`safe` now finds the mounts on servers that answer in the older format.** Very old Vault servers list their mounts at the top level of the reply instead of under a `data` key. `safe` read that reply and then returned an empty list, so a command that starts from the root, such as `safe tree` with no path, had no mounts to walk. The Vault and OpenBao versions we test against, from Vault 1.9 onward, all send the newer format and were not affected.

# Dependencies

* We updated the `vaultkv` library to v0.7.4, which contains this fix. This release doesn't change any commands or options.
