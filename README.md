sec6-fetch-metadata
===================

21:04 Sec-Fetch-Site 取值带空格被判未知；21:07 同名 Sec-Fetch-* 重复时后值盖前值且无痕迹；21:12 跨站 POST 写放行、站内写反被拦。待改：头名大小写不敏感、取最先的同名头，重复另记 duplicate:<头名> 告警；取值去空白折小写，站点值仅 same-origin、same-site、cross-site、none，非法或缺记 site-invalid、site-missing 并回退 cross-site；模式非法或缺失回退 no-cors、只非法记 mode-invalid，目标类型同退回 empty、只非法记 dest-invalid；用户激活仅 ?1 为真，写 1 不算。URL 只认 scheme://host[:port][/path]，协议主机折小写、主机去尾点、缺省端口 https 补 443、http 补 80，三者全同才同源，协议同且末两段域名同才同站。站点头非 none 且与推导不符记 site-mismatch，跨站写记 cross-site-write，同站写无激活记 activation-required，navigate 配 document 的 POST 另记 navigation-write，无码才放行；汇总计站点分布与放行、拦截数，非映射、非法方法、缺 URL 报错。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |