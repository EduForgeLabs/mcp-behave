# mcp-behave Release Checklist

> **Mandatory Policy:** Effective immediately, no `mcp-behave` release may be published to PyPI, npm, or the MCP Registry before passing real-world application validation against the mandatory core application suite.

---

## 1. Release Process

1. **Development branch:** Implement changes on a dedicated development branch (e.g., `dev/<topic>`).
2. **Automated test suites:** Run focused regression tests and the complete macOS and Linux test suites.
3. **Independent review:** Obtain focused independent Codex review approval before preparing the packaged release candidate.
4. **Release candidate metadata:** Prepare the final release candidate and version metadata (`pyproject.toml`, `package.json`, `server.json`, `CHANGELOG.md`) locally.
5. **Build without publishing:** Build Python wheel, source distribution (`python -m build`), and npm tarball (`npm pack`) locally without publishing.
6. **Record provenance:** Record the candidate commit SHA, Git tree SHA, and SHA-256 hashes for all built distribution artifacts.
7. **Isolated container installation:** Install the actual candidate wheel in fresh, isolated evaluation containers with **no** local source imports and **no** `PYTHONPATH` overrides.
8. **Real-world validation:** Run the mandatory core application suite (Section 2) using the installed candidate package.
9. **Regression comparison:** Compare results against the previous published version.
   - Any new security regression, unexplained functional failure, or misleading attribution/confidence claim **blocks publication**.
   - Known limitations may remain only if accurately documented and explicitly accepted.
10. **Owner approval & artifact promotion:** Obtain explicit owner approval before publication. Publish the **exact validated artifacts**—never rebuild different artifacts during publication without revalidation.

---

## 2. Mandatory Core Application Suite

Reuse pinned target versions, synthetic fixtures, and harnesses for:

- **MotherDuck MCP**
- **Excel MCP Server**
- **Qdrant MCP**
- **DBHub**
- **MCP Memory Service**
- **Desktop Commander MCP**

Each validation run must verify:

- Functional scenarios (`tools/list`, `tools/call`, expected errors/boundaries)
- `mcp-behave wrap` compatibility
- Active enforcement (`--enforce`) behavior
- Machine-readable output (`audit --json`, SARIF)
- Behavioral regression detection (`init` / `check`)
- Native telemetry loss reporting (`telemetry_drop` and `attribution_gap` propagation)
- Attribution confidence (`evidence_tier` and `attribution_incomplete` semantics)
- Orderly shutdown behavior and telemetry persistence (JSONL and SQLite)

---

## 3. Publication Gate

- Artifacts must be built and validated **before** any registry upload.
- Public publication to PyPI, npm, and the MCP Registry must be gated behind an explicit manual approval step (protected GitHub Release environment or manual `workflow_dispatch` promotion of the validated artifacts).
- Never push tags, trigger publication workflows, or publish packages without explicit owner sign-off.

## One-time v0.7.0 exception

The maintainer authorizes publication of candidate
48dba20c5b5e61d2a17ad8566c105e1bf7362ce0 under the
documented exception in RELEASE_ACCEPTANCE_v0.7.0.md.
All other releases remain subject to the original policy.
