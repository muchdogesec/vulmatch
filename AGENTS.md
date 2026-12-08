# Vulmatch core agent guidance

## Shared DOGESEC operating guidance

Before performing DOGESEC work in this repository, read and follow
[.agent-guidance/AGENTS.md](.agent-guidance/AGENTS.md). Repository-specific
instructions may add stricter requirements but do not replace the shared
identity, credential, authority, and product-ownership rules.

## Replaying the production CVE cron

Use the web backend's existing `cve_download` retry when available. Preserve
its `CronJobTracker`, retry number, and date window. If advancing a queued
retry, ensure only one copy can submit the import. The normal daily entry
point is `vulmatch_api.tasks.cve_download_cron` in `vulmatch_web_be`.

If you need to submit the CVE import directly, match
`vulmatch_api.tasks.get_job_data("cve_download", ...)` in `vulmatch_web_be`.
Use the tracked `last_modified_earliest` and `last_modified_latest` dates and
set all three flags explicitly to `true`:

- `ignore_embedded_relationships`
- `ignore_embedded_relationships_sro`
- `ignore_embedded_relationships_smo`

Verify the request saved by the tracker before treating a replay as
equivalent to the cron run. A direct import verifies the CVE stage only.
Use the tracker to verify the downstream enrichment stages separately.

## dogesec brand kit

Before changing dogesec or dogesec product visuals, interfaces, marketing copy,
or branded documentation, read the [brand kit agent entry point](https://muchdogesec.github.io/media_kit/llms.txt).
Use the matching product's name, logos, colour tokens and positioning. The kit's
[GitHub source](https://github.com/muchdogesec/media_kit) contains the same
guidance and assets for pinned use.
