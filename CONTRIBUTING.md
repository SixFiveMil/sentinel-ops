# Contributing to Sentinel Operations Toolkit (`sentinel-ops`)

Thank you for your interest in contributing! We welcome community contributions to expand connectors, detection templates, and hunting queries.

## Core Rules for Contributors

### 1. Strictly Zero-PII and Zero Real Data
* **Never commit real tenant data, subscription IDs, emails, IP addresses, or customer logs.**
* All test fixtures must use synthetic or RFC documentation ranges (e.g. `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` for IPs; `00000000-0000-0000-0000-000000000000` for GUIDs; `@example.com` for domains).
* Never check in `.env` files or API tokens.

### 2. Code Quality & Standards
* Follow PEP 8 style standards and include type hints where applicable.
* Any new connector or table mapping should be added to `sentinel_ops/schema/connector_catalog.py` and `sentinel_ops/ioc/models.py`.
* Ensure new features include corresponding unit tests in `tests/`.

### 3. Testing
Run the automated test suite before opening a pull request:
```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

### 4. Pull Request Process
1. Fork the repository and create your branch from `main`.
2. Make your additions or bug fixes.
3. Verify that `git status` shows zero unignored data files or binaries.
4. Submit your pull request with a clear description of the operational improvements.
