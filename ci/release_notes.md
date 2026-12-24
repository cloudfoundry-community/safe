# Dependencies

* We updated `golang.org/x/crypto` to v0.62.0, which `safe` uses for its SSH proxy connections. When the SSH server doesn't support the post-quantum ML-KEM key exchange, `safe` now prefers the P-384 and P-521 curves over Curve25519 and P-256. It still offers all of the same key exchanges, so connections that work today will keep working. This release doesn't change any commands.
