# KeyLens 产品介绍页

公网地址：<https://kazaf080726.github.io/KeyLens/>


纯静态部署目录，无后端、无构建步骤、无第三方 JS/CSS。

## 本地预览

```powershell
python -m http.server 8080 --bind 127.0.0.1 --directory .
```

打开 <http://127.0.0.1:8080/>。

## 部署

把整个 `site/` 目录上传到 GitHub Pages、Cloudflare Pages 或 Vercel 即可。

- `index.html`：页面结构
- `styles.css`：Liquid Glass 边缘材质 + 实色内容面板
- `app.js`：主题、导航、滚动揭示、复制 SHA-256
- `assets/`：工具真实运行截图（WebP）与品牌图标
- `downloads/`：Windows x64 **公开版**发布文件与 `SHA256SUMS.txt`
- 公开版刻意不包含 `有效密钥参考/`、`无效密钥参考/`，避免公开真实 keybox 私钥；用户首次使用需自备参考目录。

如果 exe 放在 GitHub Releases，把 `index.html` 中：

```text
downloads/KeyLens-windows-x64-public.zip
downloads/KeyLens-portable-public.exe
```

替换为 Release 资产直链，并同步页面上的版本、大小和两个 SHA-256 值。

## 重新生成发布文件

在项目根目录运行：

```powershell
pwsh -File .\build_windows.ps1
```

公开版构建请运行：

```powershell
pwsh -File .\build_public.ps1
```

脚本会构建 `dist-public/` 并把公开版 zip / 单文件 exe / SHA256SUMS 写入
`site/downloads/`；**不会**打包参考库。重新打包后 SHA-256 会变化，记得更新
`site/index.html` 中两个校验值。

## 截图来源

所有产品截图来自本工具真实界面，原始文件在项目根目录 `验收截图/`，未使用 AI 生成假 UI。


## Google 收录

1. Search Console 选择 **网址前置字元**：`https://kazaf080726.github.io/KeyLens/`；
2. 用 `site/google211650c4638e4e7e.html` 验证；
3. Sitemaps 提交 `https://kazaf080726.github.io/KeyLens/sitemap.xml`；
4. URL 检查 → 请求编入索引；
5. 新站通常数天到数周才出现，不要重复刷请求。
