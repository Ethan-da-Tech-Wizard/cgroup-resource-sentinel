# Contributing to Cgroup Resource Sentinel

Thanks for your interest in contributing! This project is intentionally lightweight, zero-dependency (Python 3.9+ standard library only), and safe-by-default.

## Reporting Issues & Security

- **Bugs & feature requests:** Open an issue on [GitHub Issues](https://github.com/Ethan-da-Tech-Wizard/cgroup-resource-sentinel/issues) with reproduction steps, Linux distribution/kernel version, and Python version.
- **Security vulnerabilities:** Do **not** open a public issue. Follow the private reporting instructions in [SECURITY.md](SECURITY.md).

## Development & Testing

No virtual environment or third-party packages are required. From the repository root, run the same checks used in CI (`.github/workflows/ci.yml`):

```sh
# 1. Byte-compile all modules and tests
python3 -B -m py_compile cgroupsentinel/*.py tests/*.py

# 2. Run the full unit test suite
python3 -B -m unittest discover -s tests -v
```

## Pull Request Guidelines

1. **Keep zero dependencies:** Only use the Python 3.9+ standard library.
2. **Preserve safe defaults:** Never write to `/etc/systemd/system/` or modify host state without explicit opt-in flags (e.g., `--apply`) and clear preview/rollback guidance.
3. **Add tests:** Include unit tests in `tests/` for new behavior or bug fixes, and verify all tests pass locally.
4. **Follow project standards:** Review [MAGI_LOOK_HERE.md](MAGI_LOOK_HERE.md) and [MAGI_BIBLE.md](MAGI_BIBLE.md) for code style, commentary, and fail-closed boundary conventions.
5. **No secrets or PII:** Never commit credentials, host-specific paths, or personal information.

## License

By contributing to this repository, you agree that your contributions will be licensed under the [MIT License](LICENSE).
