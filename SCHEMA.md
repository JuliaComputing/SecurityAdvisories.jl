# The JLSEC advisory schema

Security advisories against packages in the [Julia General registry](https://github.com/JuliaRegistries/General) are published in the `advisories/published` directory of this repository, grouped by year, with filenames corresponding to their uniquely assigned identifier. All published advisories have an identifier of `JLSEC-YYYY-NNN`, and are stored as Markdown files with a TOML "front-matter" section with structured metadata.

## Advisory schema (Markdown+TOML)

Each advisory is canonically stored and edited as a Markdown file with TOML frontmatter, identified by a `JLSEC-YYYY-NNN` identifier. Fields follow the [OSV schema](https://ossf.github.io/osv-schema/) with a few ergonomic shorthands:

* The `summary` is the (optional) header immediately following the frontmatter.
* The `details` are the remainder of the file.
* All other fields defined in the TOML frontmatter, as a fenced `toml` code block:
    * The `affected` packages are stored much more succinctly as an array of tables with each package's name (`pkg`) and vulnerable `ranges`. The ranges themselves are vectors of strings, using [GitHub's vulnerable version range (VVR) syntax](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/best-practices-for-writing-repository-security-advisories#affected-versions). The package names are exactly as they appear in the General registry, without the conventional `.jl` suffix.
    * Timestamps are stored directly as TOML datetimes, not as strings.
    * OSV's `credits`, `references`, and `severity` are all canonically arrays of tables with multiple fields, but JLSEC supports specifying typical entries as a single string:
        * Credits can use a shorthand `"Author Name <author@example.com>"` for the common cases where no credit type is assigned and there is only one email-based contact method
        * References can contain URLs directly; these become `WEB` reference types
        * Severities can contain the CVSS string itself
    * Additional fields whose names start with `jlsec_` are placed into OSV's `database_specific` with the prefix removed.
        * `jlsec_sources` records the databases from which the advisory was imported. For an advisory about an upstream component, each source's `affected` table maps `vendor:product` identifiers to the ranges the source reported in upstream versions.
        * `jlsec_upstream_range_overrides` records [upstream range overrides](#upstream-range-overrides) keyed by component.

### Upstream range overrides

Use the top-level `jlsec_upstream_range_overrides` table when evidence supports a correction to an upstream component's affected releases, including a translation from Git commits to releases. Use the same `vendor:product` identifiers as `jlsec_sources.affected`. OSV exports the table as `database_specific.upstream_range_overrides`.

```toml
[[affected]]
pkg = "Example_jll"
ranges = [">= 1.2.1+0"]

[jlsec_upstream_range_overrides."example:libexample"]
reviewed_ranges = [">= 1.2.1"]
reason = "The maintainer confirms the issue was introduced in 1.2.1 and has no released fix."
references = ["https://example.invalid/maintainer-advisory"]
```

`reviewed_ranges` uses the upstream component's release versions. Provide a reason and at least one evidence URL. Searches and refreshes apply the override to all Julia packages that ship the component, using current component metadata to compute their Julia ranges. An explicit `affected` reset reapplies the override. The original claims remain in `jlsec_sources.affected`, so reviewers can see changes to those claims. Remove the override once the ordinary import gives the correct result.

`affected.ranges` uses Julia package versions. For every package that ships a component with an override, searches and refreshes recompute these ranges from the override and component metadata, so hand edits to those entries do not persist. To exclude such a package entirely, delete its `affected` entry and list it under the advisory's `packages` in [`rejected.toml`](CONTRIBUTING.md#rejecting-an-upstream-advisory); a rejection keeps a package from being added, but doesn't remove a published entry. A patch that fixes only some builds of a package can't be recorded while the override is in place.

If a range override leaves no affected Julia packages, reject an unpublished advisory entirely through the [`rejected.toml` mechanism](CONTRIBUTING.md#rejecting-an-upstream-advisory). A refresh withdraws an already-published advisory automatically by setting its `withdrawn` field. If metadata later identifies affected builds again, the refresh repopulates `affected` but leaves `withdrawn` in place; to reactivate the advisory, review `affected` and remove `withdrawn`.

<details><summary>In practice, a valid JLSEC advisory looks like this:</summary>

````md
```toml
schema_version = "1.8.0"
id = "JLSEC-2025-1"
modified = 2026-07-18T02:44:25.521Z
published = 2025-10-08T17:41:37.190Z
aliases = ["CVE-2025-52479", "GHSA-4g68-4pxg-mw93"]
references = ["https://github.com/JuliaWeb/HTTP.jl/commit/e124953f388e7750f893fcf90efc72b7a59e35eb", "https://github.com/JuliaWeb/HTTP.jl/security/advisories/GHSA-4g68-4pxg-mw93", "https://github.com/JuliaWeb/URIs.jl/pull/66"]

[[affected]]
pkg = "HTTP"
ranges = ["< 1.10.17"]
[[affected]]
pkg = "URIs"
ranges = ["< 1.6.0"]

[[jlsec_sources]]
id = "GHSA-4g68-4pxg-mw93"
imported = 2025-10-07T01:14:17.940Z
modified = 2025-06-24T23:01:25.000Z
published = 2025-06-24T23:01:25.000Z
url = "https://api.github.com/repos/JuliaWeb/HTTP.jl/security-advisories/GHSA-4g68-4pxg-mw93"
html_url = "https://github.com/JuliaWeb/HTTP.jl/security/advisories/GHSA-4g68-4pxg-mw93"
```

# CR/LF injection in URIs.jl (also affects HTTP.jl)

### Description

The URIs.jl and HTTP.jl packages allowed the construction of URIs containing CR/LF characters. If user input was not otherwise escaped or protected, this can lead to a CRLF injection attack.
````

</details>

## Advisory schema (JSON)

The [`generated/osv` branch](https://github.com/JuliaLang/SecurityAdvisories.jl/tree/generated/osv) provides the exact same data in valid [OSV schema](https://ossf.github.io/osv-schema/) JSON files, grouped by year. These are intended for use by downstream tooling.
