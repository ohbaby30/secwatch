For undisclosed security vulnerabilities, please [report privately](https://github.com/ohbaby30/secwatch/security/advisories/new) first and do not describe them in a public PR. You can confirm the CLA in a private fix PR as described in the [contributing guide](https://github.com/ohbaby30/secwatch/blob/main/CONTRIBUTING.md).

如涉及尚未公开的安全漏洞，请先[私密报告](https://github.com/ohbaby30/secwatch/security/advisories/new)，不要在公开 PR 中描述漏洞。私密修复补丁可在私密修复 PR 中按[贡献指南](https://github.com/ohbaby30/secwatch/blob/main/CONTRIBUTING.zh-CN.md)确认 CLA，无需为了签署协议提前公开漏洞。

## Changes and verification / 改动与验证

<!-- Briefly describe the problem, impact, verification steps and results. Remove real addresses, tokens and customer information. -->
<!-- 简述解决的问题、影响范围、验证步骤和结果。请隐去真实地址、令牌和客户信息。 -->

## Contribution sources and third-party material / 贡献来源与第三方材料

<!-- List the actual contributors, co-contributors and the part each is responsible for; say so if it is your own original work. For third-party code, documentation or assets, list the source, license, compatibility with AGPL-3.0-only, and the rights to and restrictions on proprietary/closed-source commercial distribution and sublicensing. Never assume these rights. For material limited to open-source use, state whether it is isolated, replaced or rejected. If there is none, write "None". -->
<!-- 列出实际贡献者、共同贡献者及各自负责范围；如为本人原创请注明。如含第三方代码、文档或素材，请分别列出来源、许可证、与 AGPL-3.0-only 的兼容性、专有/闭源商业发行及再许可权限和限制；不得默认有权，开源限定材料请注明隔离、替换或拒收安排；没有请写“无”。 -->

- Contributors and scope / 实际贡献者、共同贡献者及范围：
- Third-party material: source, license, compatibility, commercial and sublicensing rights / 第三方材料的来源、许可证、开源兼容性、专有或闭源商业发行及再许可权限与限制：
- Organization or employer authorization / 单位或雇主授权：<!-- If an organization, employer or other rights holder owns the rights, confirm that you have written authorization covering the full scope actually granted (commercial, proprietary, multi-tier sublicensing, succession). If it is insufficient, state whether a separate agreement will be signed or the PR put on hold. Do not upload documents or disclose internal information. 如涉及职务作品或单位、雇主或其他权利人持有版权，请说明已取得覆盖实际授予范围（含商业、专有、多层次再许可、承继等）的书面授权；权利不足请注明另签或暂停；不要公开上传证明或披露企业内部信息。 -->

## Contribution license / 贡献授权

External contributors: please read [CLA 1.1](https://github.com/ohbaby30/secwatch/blob/main/CLA.md) ([English translation](https://github.com/ohbaby30/secwatch/blob/main/CLA.en.md)) and confirm it as described in the [contributing guide](https://github.com/ohbaby30/secwatch/blob/main/CONTRIBUTING.md). You keep the copyright you hold by law. The project owner may sublicense your contribution and use it in closed-source or paid versions.

To confirm, copy the full SHA of the last commit from the PR's **Commits** page. Each contributor must then post a confirmation comment in this PR's **Conversation** from their own account, and confirm again after pushing new commits or rewriting history. Nobody may sign for someone else, and the checkboxes below do not replace this comment. Do not post identity documents, private contact details or internal authorization files.

外部贡献者请阅读 [CLA 1.1](https://github.com/ohbaby30/secwatch/blob/main/CLA.md)，按[贡献指南](https://github.com/ohbaby30/secwatch/blob/main/CONTRIBUTING.zh-CN.md)完成确认。你保留自己依法享有的著作权，项目方可再许可并将贡献用于闭源或收费版本。

确认方式：在 PR 的 **Commits** 页复制最后一条提交的完整 SHA，由每位贡献者用本人账号分别在本 PR 的 **Conversation** 发表确认评论（格式见贡献指南）。推送新提交或改写历史后，请在合并前对最新提交重新确认。请勿由他人代签，下方复选框不能代替本人的确认评论。请勿公开证件、私人联系方式或企业内部授权文件。

### Maintainer checklist / 维护者合并前核对

Check conditional items only when they apply; otherwise write "N/A". 以下条件事项仅在涉及时核对；不涉及的写“不适用”。

- [ ] Contributors and sources verified; third-party sources, licenses and restrictions listed, with AGPL-3.0-only compatibility and closed-source commercial distribution and sublicensing rights checked. / 已核实实际贡献者、共同贡献者及贡献来源；涉及第三方材料的，已列明来源、许可证和限制，并核实与 AGPL-3.0-only 的兼容性及闭源商业发行、再许可权限。
- [ ] Written authorization from any organization, employer or other rights holder covers the full scope actually granted, including succession under CLA Section 4; not replaced by individual confirmation, and no documents made public. Merging paused if insufficient. / 涉及单位、雇主或其他权利人的，已核实书面授权覆盖实际授予范围（含商业、专有、多层次再许可、CLA 第 4 条承继等），个人确认未替代，证明未公开提交；权利不足时暂停合并，补齐授权后方可合并。
- [ ] For each person: comment from their own account, CLA version, permanent link and full SHA of the latest commit checked; or all contributions belong to the project owner. / 已逐人核对本人账号发表的确认评论、协议版本及协议永久链接、PR 最新提交的完整 SHA，或确认全部为项目权利人自有贡献。
- [ ] Content from channels outside PRs not treated as CLA confirmation or authorization, and moved to a formal PR before merging (other legally valid licenses excepted); private fix records kept with their original visibility, and authorization documents stored separately from vulnerability details. / 涉及非 PR 渠道内容的，已确认其未被直接视为完成 CLA 或合并授权核验，拟并入内容已转为正式 PR 并完成确认（不排除其他依法有效的独立授权）；涉及私密修复的，确认记录按原协作区可见范围保管，授权证明与漏洞技术细节分开保存。
- [ ] Applicable authorization records kept and required verification completed. / 已留存适用的授权记录，并完成本次改动所需的验证。
- [ ] No real public IPs, personal domains, keys, tokens, local paths or real hosting provider names (test samples use only RFC 5737 ranges and neutral names). / 已确认不包含真实公网 IP、个人域名、密钥、令牌、本机路径或真实节点商名（测试样例仅用 RFC 5737 测试段与中性名称）。
