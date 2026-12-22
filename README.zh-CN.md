# pdf-redaction-audit

零依赖本地命令行 PDF 脱敏体检工具：检查你“涂黑”过的 PDF 是否仍然残留可提取文字、敏感信息（SSN、银行账号/卡号、IBAN、邮箱、手机号、金额）、`/Info` 元数据、XMP 流、批注、表单、内嵌文件或 JavaScript。

**0 字节上传，且绝不在终端回显敏感原文**（仅输出命中数量与风险项）。

## 为什么需要它？

很多 PDF 查看器或免费网页里的“涂黑”，本质上只是在真实文字图层上方画了一个黑色矩形——复制粘贴、脚本提取照样能把账号、身份证号或余额扒出来。

## 使用方法

```bash
# Node.js 版（零依赖，Node 18+）
node bin/audit.mjs your-file.pdf
node bin/audit.mjs --json your-file.pdf

# Python 版（纯标准库即可跑；若装有 pymupdf 自动启用高精度引擎）
python pdf_redaction_audit.py your-file.pdf
```

运行自测：`npm test`

退出码：`PASS` / `WARN` 返回 `0`，`FAIL` 返回 `1`（可直接接入发送前检查脚本或 CI）。

## 诚实边界

- 零依赖模式扫描未压缩与 `FlateDecode` 流中的 `BT ... ET` 文本块；若遇特殊 `ToUnicode`/CID 编码字体，建议同时安装 `pymupdf` 复核。
- 本工具为技术辅助检查，不构成法律或合规认证，对外发送前务必人工逐页目检。

## 发现 FAIL 怎么办？

如果想在浏览器里断网完成**物理擦除像素 + 重建纯图片 PDF 1.4 + 元数据彻底清零**，可使用免费开放第 1 页导出的本地工具：[LocalStatement True PDF Redactor](https://localstatement.p3ngsam.com/redact/)。

## License

MIT
