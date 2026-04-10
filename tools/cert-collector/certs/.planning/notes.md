# Notes: CIC Turn3 Arbitration

> **最后更新**: 2026-03-29 20:33 +08

## 调研发现

### 数据差异
**来源**: Internal cert audit logs
**要点**:
- 实测签名算法：MD5 2.3%, SHA-1 68.6%, SHA-256+ 29.1%
- 论文声称：MD5 9.8%, SHA-1 22%, SHA-256+ 68.3%
- Distinct cert数量：论文123 vs 实际73 → 需要解释采样口径

### 合规要求
**来源**: USENIX Security 2025 CFP + Open Science政策
**要点**:
- 2025起需Open Science附录，列出Artifact与访问方式
- Artifact需托管在永久平台如Zenodo
- 现有稿件仅有Appendix A（Reproducibility），缺独立Open Science附录

### 法律环境
**来源**: Singapore CMA, Computer Misuse Act; 企业VDP
**要点**:
- CMA无研究豁免；VDP不提供法律免责
- 研究前需取得系统所有者许可或在受控环境重放

## 决策记录
- {待填写}

## 待解决问题
- [ ] 如何公开数据又防止敏感泄露？
- [ ] Distinct cert差异的解释框架？
- [ ] Open Science附录需要哪些artifact？
