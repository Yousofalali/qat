# Directory and ecosystem-list submission policy

This policy governs any submission of QAT Aegis to curated lists, registries,
awesome-lists, newsletters or link directories. The Aegis publish workflow
**never** opens pull requests or issues, sends email, posts to social media or
submits to directories. Its optional `directory_packet` input only writes a
draft artifact for the owner to review.

## Rules

1. **Manual and owner-driven only.** A human maintainer submits each entry from
   the owner's account. No bots, automation, bulk scripts, sockpuppets or
   automated PR farms. Automated "submit to N awesome-lists" behaviour is
   explicitly out of scope and must not be added.
2. **Genuine fit first.** Submit only to lists that are actively maintained,
   have a relevant category and whose contribution guidelines allow the entry.
   Read the current `CONTRIBUTING.md` and entry format before opening anything.
3. **One submission at a time.** At most one PR/issue per list per release.
   Do not open duplicate submissions to the same list, and do not re-submit
   after a rejection unless a maintainer invites it.
4. **Disclose affiliation.** State that you are a QAT maintainer. Do not
   impersonate a user or ask others to astroturf the submission.
5. **Be factual.** Describe what the code does and its limits. Do not claim
   independent verification, formal verification, remote attestation, TEE/PQ
   support, benchmarks or endorsements that are not true and documented.
6. **Link only to live artifacts.** Verify that the package/version/image/page
   you link is actually published and not yanked before submitting. The
   `directory-packet.py --check-live` option performs read-only HTTP checks and
   records the result in the packet; it does not submit anything.
7. **Respect maintainers.** Follow each community's code of conduct, respond to
   review politely, accept rejection, and never ping maintainers repeatedly or
   escalate across channels.
8. **No list gaming.** No paid stars, votes, fake accounts, coordinated
   upvoting, link farms, SEO spam or creating "awesome" lists solely to add
   this project. No spam to newsletters, journalists or directories.
9. **Keep entries current.** If a listed coordinate is yanked, renamed or
   deprecated, open one corrective PR/issue with the accurate information or
   ask the owner to remove the entry.
10. **Record submissions.** Keep the submission table in the generated packet
    (directory, date, URL, outcome) so the owner can avoid duplicate outreach
    and report honestly on adoption.

## What the workflow does instead

- `directory_packet=true` generates `PACKET.md` and `packet.json` under
  `packaging/aegis/dist/directory-packet/` and uploads them as a workflow
  artifact.
- It does not run `gh pr create`, `gh issue create`, any PR-creation action, or
  any network write. `packaging/aegis/scripts/check-workflow.py` enforces the
  absence of PR/issue automation on every run.
- The packet is a draft. The owner decides whether and where to submit, edits
  the description for each community, and submits manually.
