# Security Removal Notes

This audit removed or stopped shipping copy-pasteable credentials from:

- active and legacy `.env.example` files
- dashboard login forms with prefilled passwords
- the admin user creation shortcut that used a fixed analyst password
- helper scripts that embedded admin passwords or shared HMAC secrets

What was not rewritten automatically:

- existing Git history still contains prior demo credentials and defaults
- runtime defaults inside `central/config.py`, `backend/config.py`, and related code paths were not removed automatically because doing so would change bootstrapping behavior for the current demo stack

Recommended rotation steps:

1. Generate new values for `SLAID_HMAC_SECRET`, `SLAID_JWT_SECRET`, `SLAID_EXECUTOR_HMAC_SECRET`, `SLAID_ADMIN_PASSWORD`, `SLAID_SECURITY_PASSWORD`, and any agent bootstrap tokens.
2. Update your real environment files, CI/CD secrets, and compose overrides with the rotated values.
3. Reissue or rotate any enrolled agent shared secrets or enrollment tokens if the old values were ever used outside a local demo.
4. Review helper scripts and local shells for exported credentials that may still exist outside the repository.

History scrubbing guidance:

1. Review the commit history for previously committed secrets or demo credentials.
2. If any real secret was ever committed, use a history-rewrite tool such as `git filter-repo` or BFG in a separate maintenance window.
3. Force-push only after coordinating with collaborators and rotating the affected credentials first.

This repository history was not rewritten by the audit.
