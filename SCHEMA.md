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
    * Any additional fields whose names start with `jlsec_` are placed into `database_specific` (with the prefix removed). Currently there is only one supported database specific field, `jlsec_sources`, which stores information about the database(s) from which the advisory was imported (if imported). When an advisory was identified through an upstream (non-Julia) component — like the libraries that `_jll` packages provide — each source entry additionally lists its affected components in its own `affected` table, mapping each matched `"vendor:product"` identifier to that component's vulnerable ranges, verbatim in the source's own version numbers (e.g. `"lapack_project:lapack" = ["<= 3.10.0"]`).
    * Each `affected` entry can have its own `jlsec_upstreams` table, exported as `affected[].database_specific.upstreams`. See [reviewed upstream ranges](#reviewed-upstream-ranges).

### Reviewed upstream ranges

Use `jlsec_upstreams` when evidence supports a correction to a component's affected releases for this Julia package, including a translation from Git commits to releases. It is keyed by the same `vendor:product` identifiers as `jlsec_sources.affected`.

```toml
[[affected]]
pkg = "Example_jll"
ranges = [">= 1.2.1+0"]

[affected.jlsec_upstreams."example:libexample"]
reviewed_ranges = [">= 1.2.1"]
reason = "The maintainer confirms the issue was introduced in 1.2.1 and has no released fix."
references = ["https://example.invalid/maintainer-advisory"]
```

`reviewed_ranges` uses the upstream component's release versions. Provide a reason and at least one evidence URL. In automated searches and refreshes, including an explicit `affected` reset, the review takes precedence for that component in this package, and JLSEC recomputes the Julia ranges using current component metadata. The feed's claims are still stored in `jlsec_sources.affected`, so changes to those claims can be reviewed. Remove the review once the ordinary import gives the correct result.

`affected.ranges` uses Julia package versions. Build-specific details such as a patch applied to one JLL build should be assessed in Julia package versions.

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
