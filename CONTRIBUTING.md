# Contributing to SecWatch

**English** | [简体中文](CONTRIBUTING.zh-CN.md)

You are welcome to report problems or make suggestions through [Issues](https://github.com/ohbaby30/secwatch/issues). Please remove real IPs, domains, keys, tokens and customer information first. Report suspected vulnerabilities privately as described in the [security policy](SECURITY.md). Reporting one does not require signing the CLA.

## When you do not need to sign the CLA

You do not need to sign the CLA to:

- Install, deploy or use SecWatch.
- Report bugs or request features.
- Take part in general technical discussions.
- Submit reproduction steps that only illustrate a problem and are not intended to be merged.
- Report a security vulnerability through a private channel.

## Feedback channels and contributions

[Issues](https://github.com/ohbaby30/secwatch/issues), GitHub comments, email, private chats and other channels outside pull requests may be used for feedback, requests and technical discussion.

Content in these channels does not count as confirming the project's CLA or as completing the authorization check required for merging. Nor does it automatically license code or other works for inclusion in the project. This does not deny any other separate license that is legally valid.

Code, patches, documentation, design assets and other copyrighted content intended for the project must still be submitted through a formal pull request (PR), with confirmation of the applicable CLA version and the authorization check described in this guide.

Maintainers must not copy third-party patches, code or assets into the project without the necessary authorization check.

## Submitting changes

1. Create a branch from the latest `main` and try to solve only one problem per PR. Explain the reason for the change, its impact and how you verified it.
2. When you change code, run `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests` in the repository root. Test fixtures and examples may use only the RFC 5737 test ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and neutral node names. Real public IPs, personal domains and real hosting provider names are not allowed. For documentation changes, check links, examples and rendering.
   After changing `secwatch_agent.py` or `secwatch-update`, copy it to the Hub's hosted files. The maintainer then signs them again with an offline key (`tools/sign-agent-release`). Until then `test_published_files_are_signed` fails, and contributors can leave it.
3. List the actual contributors and co-contributors in the PR, and the part each is responsible for.
4. If you include third-party material, state its source, license and usage restrictions in the PR, and check and record separately: (1) its compatibility with the project's open-source license (AGPL-3.0-only); and (2) whether it may be used for proprietary or closed-source commercial distribution, sublicensing and similar purposes within the scope actually granted by the CLA. Rights to closed-source commercial distribution and sublicensing must be verified separately and never assumed. If the material's open-source license permits use but does not cover those purposes, record the restriction and consider isolating, replacing or rejecting the material. Third-party material is outside the scope of the individual CLA. Do not submit other people's work as your own original contribution.
5. If the rights belong to an organization, employer or other rights holder, or the contribution is a work made in the course of employment that needs the organization's authorization, obtain written authorization first. It must cover the full scope actually granted, including commercial use, proprietary or closed-source distribution, multi-tier sublicensing and the succession of rights under Section 4 of the CLA. If the authorization is insufficient, sign a separate agreement or hold the submission. An individual CLA confirmation cannot replace authorization from an organization or other rights holder. Do not submit supporting documents publicly. Provide them privately as the maintainer requests, and do not upload authorization letters or disclose internal company information in a public PR.

## Confirming the individual CLA

First read [CLA 1.1](https://github.com/ohbaby30/secwatch/blob/main/CLA.md) on the default branch of the target repository. The Chinese text is the authoritative version; an [English translation](CLA.en.md) is provided for reference. You keep the copyright you hold by law, and you allow the project owner to use your contribution in closed-source and paid versions and to sublicense it to third parties. If you do not agree, do not submit the confirmation.

Each confirmation covers only the contributions it expressly lists. When the CLA version changes, contributors to external PRs that have not been merged must expressly confirm the current version before the PR can be merged. Existing confirmations remain under their original version and are not upgraded automatically.

Open the agreement on GitHub and press `y` to get a permanent link to that version. On the PR's **Commits** page, copy the full SHA of the last commit. Replace the two bracketed parts below with the actual values. Each contributor must then post it as a new comment in the PR's **Conversation** from their own account.

> I have read and agree to the SecWatch Individual Contributor License Agreement 1.1 ([permanent link to the agreement]). I confirm that I have the right to license, under that agreement, the contributions I have provided in this PR up to commit [full commit SHA].

Ticking a checkbox is not enough, and nobody may sign for someone else. After you push new commits or rewrite history, post a new comment for the latest commit before merging. Each PR needs its own confirmation. When several people collaborate, each contributor must confirm separately and state which part they are responsible for.

## Security fixes

Submitting only a private vulnerability report or reproduction steps requires no license. If you later provide a patch to be merged, you can confirm the CLA version and commit in the same way in a private fix PR. You will not be required to disclose a vulnerability early in order to sign the CLA. If the patch is also opened as a public PR, please confirm again there. Private confirmation records are kept with the visibility of the original collaboration space. If the project owner changes, private records may be transferred only where lawful and necessary, with confidentiality and access restrictions. Authorization documents are stored separately from technical vulnerability details.

## Maintainer checks before merging

- Verify the actual contributors, co-contributors, commit sources and third-party licenses. For third-party material, check separately its compatibility with the project's open-source license and the rights to proprietary or closed-source commercial distribution and sublicensing, and record any restrictions. Never assume these rights. For material limited to open-source use, consider isolating, replacing or rejecting it. If an organization or other rights holder owns the rights, also verify that the written authorization covers the full scope actually granted (including commercial use, proprietary use, multi-tier sublicensing and succession). If it is insufficient, sign a separate agreement or pause. An individual confirmation is no substitute, and supporting documents must not be submitted publicly.
- For each person, check the commenting account, the CLA version, the permanent link to the agreement in the target repository and the SHA of the latest PR commit. New confirmations must use the version currently accepted by the target repository (1.1). When the CLA version changes, external PRs that have not been merged must be expressly confirmed under the current version before merging, and existing confirmations are not upgraded automatically. Do not accept agreement text modified by the PR itself.
- Verify that content from channels outside pull requests, such as Issues, GitHub comments, email and private chats, has not been treated as CLA confirmation or as the authorization check for merging. Any code, patches, documentation or design assets to be merged must go through a formal PR with confirmed authorization. This does not exclude other separate licenses that are legally valid.
- Keep a copy of the agreement, links to the PR and comments, the account, the time and content of the confirmation, the commit SHA and the merge record. Store only what is necessary, and do not commit additional identity or authorization material to the public repository. If the project owner changes, private records may be transferred only where lawful and necessary, with confidentiality and access restrictions. Store authorization documents separately from vulnerability details.
- Merge only when authorization is clear and verification is complete. Pause merging if a confirmation is missing or ownership is unclear. Changes made solely by the project owner, who holds all rights to them, need no self-signed confirmation.
