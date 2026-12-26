# Portfolio security and recovery

Scope is the eight HTML files in _security/manifest.json. The check does not cover other repositories, additional pages, account access or provider infrastructure. Use GitHub private vulnerability reporting if available or contact the owner privately via LinkedIn. Do not post sensitive details publicly.

## Verify before publishing

Use Python 3.10 or later from a trusted checkout at the repository root. No packages are required.

    python -I _security/check.py
    python -I _security/check.py --live

The second command performs ordinary HTTPS reads of the eight public pages and compares exact bytes. A cache or hosting transformation may also cause a mismatch. Investigate before treating it as an incident. Store a trusted copy of the code and manifest separately. A writer who controls this repository can replace both.

## Make an intentional change

Review every HTML, workflow and script change first. Keep blocks inline and avoid style attributes. Add new page names and exact destinations to the checker after review. Never run refresh on untrusted input. Refresh authorizes the current scripts and styles.

    git diff
    python -I _security/check.py --refresh
    python -I _security/check.py
    git diff

Commit the updated pages and manifest together. After publication test the carousel, preview images, molecule controls and contact links. The integrity workflow runs on pushes to main and pull requests. It does not itself block deployment. Require its verify job through a main branch ruleset if appropriate.

## Boundaries

Each page declares a restrictive CSP immediately after the character encoding. Inline JavaScript and CSS must match approved SHA-256 digests. JSON-LD is inert structured data. Images are embedded, network connections and forms are disabled, external navigation remains available. Referrer disclosure is disabled. Trusted Types directives apply where supported. Meta policies cannot enforce frame-ancestors. Header controls require a compatible host or proxy. Do not put secrets, client data or credentials in the site or its history.

## Account checklist

Confirm HTTPS enforcement in Settings > Pages. Use phishing-resistant two-factor authentication and offline recovery codes. Review collaborators, deploy keys, authorized applications, recovery methods and tokens. Restrict pushes, force pushes and deletion on main after establishing a working recovery path. Use separate review where available. These settings are not changed by this code.

## Incident recovery

From a trusted device secure the account first. End unknown sessions and revoke affected credentials. Preserve commit IDs, activity logs and workflow evidence. If the site is serving harmful content, unpublish it while investigating. Compare the entire tree and deployment settings with a trusted backup. Restore reviewed files on a clean branch, review the diff and merge through normal controls. Rotate exposed credentials even if the content has been removed. Verify the deployed pages and review account access again.

Pre-hardening reference for rollback only: 3c05e1440c11713463f43c0875dc4b4e087ce8e8. Reverting the hardening commit removes the new protections. Prefer restoring a verified hardened revision.
