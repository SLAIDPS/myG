# Patch Proposals

These patches were not auto-applied because they change runtime security posture or container execution characteristics and should be reviewed before rollout.

Apply one with:

```bash
git apply analysis/patches/<patch-name>.patch
```

Available patches:

- `0001-require-runtime-secrets.patch`
  - removes executable default secrets from the active runtime path and requires injected values
- `0002-non-root-python-services.patch`
  - converts the Python service images to run as non-root users
