# KeyLens · 密钥解剖台

> 零第三方依赖的 Android keybox 归属与有效性深度解析工具。每次启动必须显式选择
> **本地版（严格零远程请求）** 或 **联网版（本地校验 + Google 官方吊销查询）**。
> 面向 Google / OnePlus / 小米及其他品牌，支持批量导入、L0–L10 分层拆解、
> RKP Provisioning 全字段解剖、**Verified Boot State green 才通过 / orange 不通过**、
> 本地日期过期判断、主备密钥建议、自动分类、全批次重命名预览/原地或副本执行与多格式导出。
>
> 开源仓库：<https://github.com/kazaf080726/KeyLens>
>
> 公开源码**不包含**真实 keybox 参考库、验收截图、构建产物或私用完整版；
> 需要参考库时请放到 `有效密钥参考/`、`无效密钥参考/`，或使用 exe 同级目录。
> 本地验收报告与截图属于本机交付物，不随公开源码发布。

---

## 1. 快速开始

### 环境
- Windows 10/11、macOS 或 Linux
- Python **3.10+**（本项目在 Windows + Python 3.15 实测）
- **不需要**安装任何第三方 Python 包，不需要 Node.js

### 启动图形界面

双击 `启动密钥解剖台.bat`，或在项目目录执行：

```powershell
python app.py
```

工具会自动打开浏览器访问 `http://127.0.0.1:<随机端口>/`。关闭命令行窗口或按
`Ctrl+C` 即停止本地服务。服务只绑定 `127.0.0.1`，不对局域网/公网开放。

如果没有自动打开浏览器，复制终端输出的本地 URL 手动访问即可。UI 的会话令牌
写在页面 `<meta>` 中；API 请求必须携带该令牌。

### 命令行模式

```powershell
# 对整个目录做摘要解析
python app.py --cli "D:\Keys\batch"

# 单个文件 + JSON 导出
python app.py --cli "D:\Keys\keybox.xml" --format json

# 手动覆盖线程数/批大小/超时/重试
python app.py --cli "D:\Keys" --workers 4 --batch 8 --timeout 30 --retries 2

# 检查参考库是否完整
python app.py --check
```

### 启动模式（必选，不可跳过）

GUI 首次打开会显示不可关闭的模式选择页；没有默认选中，不会超时自动进入，也不会
静默降级。模式在启动时写入服务端会话，并记录到每个结果、详情、导出和重命名映射。

| | 本地版 | 联网版 |
|---|---|---|
| 远程请求 | **零**（socket 都不会打开） | 仅 `https://android.googleapis.com/attestation/status` 的 GET |
| 本地校验 | 完整严格清单 | 先完整执行本地版 |
| 吊销 | 只读 `缓存/status.json`；无缓存=未知 | 在线查询；失败回退缓存；查询失败≠未吊销 |
| 深度字段 | L0–L10 + 根类型/逐证书有效期 | 额外：来源、安全级别、Attestation、RKP、可解释评级 |
| 刷新 | 无按钮、API 403 | 用户可强制刷新吊销列表 |

`--cli` 与 `--check` 始终按本地版运行，不访问网络。

CLI 输出总览、主备建议和导出文件路径；不会弹出浏览器。

### 测试

```powershell
python -m unittest discover -s tests -v
```

---

## 2. 目录说明

```
KeyBox解剖工具/
├─ app.py                      # 启动器（GUI/CLI）
├─ 有效密钥参考/               # 用户提供的有效参考（原样保留，不修改）
├─ 无效密钥参考/               # 用户提供的无效参考（原样保留，不修改）
├─ keylens/
│  ├─ asn1.py                  # DER / X.509 / P-256 / P-384 / ECDSA / RSA 验签
│  ├─ cbor.py                  # Provisioning Information CBOR 解码
│  ├─ parser.py                # keybox / PEM / 通用文本解析
│  ├─ checks.py                # 私钥匹配、链验签、完整性检查与缓存
│  ├─ attestation.py           # KeyDescription（OID .17）只读解析
│  ├─ remote.py                # 吊销状态/12h 缓存/四状态（本地只读）
│  ├─ root_registry.py         # Google/AOSP EC/AOSP RSA/Knox 公钥指纹
│  ├─ features.py              # 结构指纹与参考相似度
│  ├─ refs.py                  # 参考库只读索引（启动时只解析一次）
│  ├─ classify.py              # 厂商、日期、有效性、主备、分类
│  ├─ layers.py                # L0–L10 报告生成
│  ├─ jobs.py                  # 自适应线程池、批处理、进度、基准
│  ├─ naming.py                # 重命名兼容 API / 文件名工具
│  ├─ rename_ops.py            # 全批次预览、原地/副本执行、映射表
│  ├─ exports.py               # CSV / JSON / Markdown / TXT
│  ├─ server.py                # 仅 127.0.0.1 的本地 HTTP API
│  ├─ paths.py                 # 开发/PyInstaller 资源与可写数据目录
│  ├─ resources.py             # 硬件检测与并发规划
│  └─ dates.py                 # 本地时区、到期规则、日期候选
├─ web/                        # 液态玻璃 + 表达性 Android 风格 UI
├─ site/                       # 纯静态产品介绍页 + downloads/
├─ build_windows.ps1           # 含参考库的私用 PyInstaller 构建
├─ build_public.ps1            # 不含参考样本的公开构建
├─ release_to_desktop.ps1      # 公开构建成品复制到桌面
├─ site/                       # 公网静态页与公开下载
├─ app.ico                     # 工具自有图标
│  ├─ index.html
│  └─ assets/{styles.css,app.js}
├─ 输出/                       # 任务结果、summary.json、导出报告、截图
├─ 重命名输出/                 # 重命名副本（原文件永远不动）
├─ 日志/                       # 不含密钥正文的运行日志
└─ tests/                      # 单元 + 集成 + HTTP 端到端测试
```

首次运行时，`输出/`、`重命名输出/`、`日志/` 会自动创建。

---

## 3. 它到底解析什么

### 3.1 Android keybox XML

典型结构：

```xml
<AndroidAttestation>
  <NumberOfKeyboxes>1</NumberOfKeyboxes>
  <Keybox DeviceID="……">
    <Key Algorithm="ecdsa">
      <PrivateKey format="pem">-----BEGIN EC PRIVATE KEY-----…</PrivateKey>
      <CertificateChain>
        <NumberOfCertificates>4</NumberOfCertificates>
        <Certificate format="pem">-----BEGIN CERTIFICATE-----…</Certificate>
        …
      </CertificateChain>
    </Key>
  </Keybox>
</AndroidAttestation>
```

工具会：
- 解析 XML 结构、声明数量、DeviceID、私钥曲线；
- 从私钥**推导公钥**并与叶证书比对，不保留、不输出私钥标量；
- 逐环验证 ECDSA（P-256/P-384）与 RSA PKCS#1 v1.5（SHA-1/256/384/512）签名，验证根证书自签名；
- 把根证书指纹与参考库本地信任锚、内置 Google/AOSP/Knox 公钥指纹比对；
- 读取叶证书 Provisioning Information 扩展（OID `.30`）的 CBOR 字段；
- 读取 KeyDescription/attestation 扩展（OID `1.3.6.1.4.1.11129.2.1.17`）的 RootOfTrust、challenge、安全级别、purpose/version 等字段；
- 计算 L0–L10 的字符、字节、编码、字段、位模式、日期、参考相似度与结论。

> 重要：**本地版**不联网，无法确认 Google 侧实时吊销/封禁；所有“有效”都是
> **本地静态检查通过**，详情页明确写“本地校验/吊销未知”。**联网版**只额外查询 Google
> 官方 status 列表；查询失败仍标未知，不判无效；吊销未命中也不等于 Play Integrity 必过。

### 3.2 Provisioning 字段的语义

工具区分 **AOSP 公开字段**与**样本中观察到、但 AOSP CDDL 未定义**的字段：

| 字段 | 含义 | 来源/置信度 |
|---|---|---|
| `1` | 近 30 天签发证书数（近似） | AOSP CDDL；数值异常高会作为风险提示 |
| `3` | 设备厂商字符串（Google/OnePlus/Xiaomi/…） | **非 AOSP 标准字段**；按样本一致性推断，UI 标“需人工确认” |
| `4` | 已验证的证明实体（STRONG_BOX/TEE） | AOSP CDDL；样本缺失时标未知 |
| `5` | 厂商/供应扩展 map：`5.1` 供应状态、`5.2` Verified Boot Hash（64-hex）、`5.6` Form Factor | **非 AOSP 标准字段**；只作证据，不编造官方含义 |
| `6` | 设备是否被报告丢失 | AOSP CDDL |
| `7` | **系统安全补丁级别**，格式 `YYYYMMDD` | AOSP CDDL；**不是密钥到期日** |
| `8` | 供应时 Verified Boot State（green/yellow/orange/red） | AOSP CDDL；**当前检测要求 green：green=通过，orange=不通过**；yellow/red 也不通过；缺失=未知 |

AOSP 参考文档：<https://source.android.com/docs/security/features/keystore/attestation>

详情页的 **RKP Provisioning 信息** 卡片会逐项显示：`Manufacturer`、`Certs Issued (30d)`、
`System Patch Level`、`Verified Boot State`、`Form Factor`、`Verified Boot Hash`、
`Raw CBOR Map`（完整 JSON 展开）。总览表新增 Verified Boot State 列与筛选器。

工具绝不把“证书由 Google CA 签发”误当成“设备厂商是 Google”。`Google LLC`
在这里是证书链 CA，品牌归属看扩展字段 `3` 或明确证据。

---

## 4. 厂商：Google / OnePlus / 小米 / 其他 / 未知

内部类别：

| 类别 | 界面显示 | 主要依据 |
|---|---|---|
| `google` | 谷歌 Google | 扩展字段 3 = Google 等明确厂商值 |
| `oneplus` | 一加 OnePlus | 扩展字段 3 = OnePlus |
| `xiaomi` | 小米 Xiaomi | 扩展字段 3 = Xiaomi / Redmi / POCO |
| `other` | 其他品牌 | 字段 3 是明确品牌，但不属于以上三类（如 Nothing/nubia） |
| `unknown` | 未知 | 没有可信厂商字段；不从 CA、文件名或猜测量归属 |

### 关于“Google One Plus”

需求原文中的“Google One Plus”存在两种可能理解：**Google One 套餐名**，或
**Google 与 OnePlus 两个品牌**。参考文件实际给出的厂商字段是三个独立值
`Google`、`OnePlus`、`Xiaomi`，因此本工具：

- 严格区分 Google、OnePlus、Xiaomi；
- 在筛选器中提供 **“Google / OnePlus 合并视图”**，只用于把两个品牌放一起查看；
- 重命名文件名按实际厂商分开：`Google-...xml` 与 `OnePlus-...xml`，不合并；
- **不会**把 Google One 套餐资格、OnePlus 设备或 Google 账号状态混为一谈；
- 不声称能从 keybox 中看出“Google One Plus 订阅资格”——该信息无法离线确认。

---

## 5. 日期与过期规则

### 5.1 数据来源
- 使用**运行工具这台电脑的本地系统日期/时区**；
- 不联网校时；
- 证书中的 UTC 时间会换算成本地时间显示；
- 日期列统一 `YYYY-MM-DD`，原始 UTC/X.509 值保留在 L8 表。

### 5.2 到期规则（精确、可追溯）

> 以证书 `notAfter` 的精确时刻换算成本地时间为准：本地当前时间 **≤ notAfter 时有效**
> （含相等瞬间），超过即过期；**到期日当天并非整天有效**。
> 剩余/过期天数按本地日历日期差显示，0 天表示当天，并另附精确剩余或已过时长。

示例：证书 `notAfter = 2026-12-21T18:45:43Z`，本地是 UTC+8，则本地截止时刻为
`2026-12-22 02:45:43`。到期日是 **2026-12-22**，但在 02:45:43 之前仍有效。

### 5.3 不要混淆的日期
- 字段 `7`：系统安全补丁级别，**不是到期日**；
- 中间/根证书到期：说明链证书寿命，**不替代叶证书到期**；
- 文件修改时间：只作追溯线索，**不作为密钥到期**；
- `APPROVED/NOT_APPROVED`：供应状态观察值，**不是日期字段**。

---

## 6. 有效性判断（为什么有时是“未知”）

工具把“能否用”拆成多层证据，而不是一个拍脑袋的绿勾：

1. **格式/完整性**：XML、证书数量、私钥格式/是否可解析、是否截断/重复；
2. **密码学**：私钥↔叶证书公钥匹配、逐环 ECDSA/RSA 验签、根证书自签名；
3. **根类型**：Google / AOSP EC / AOSP RSA / Knox / Unknown；Unknown 不推荐作主密钥；
4. **时间**：按本机时钟逐张检查 notBefore/notAfter；
5. **供应元数据**：`APPROVED/NOT_APPROVED`、设备类型、Verified Boot State（**必须 green 才通过；orange 不通过；缺失/无法识别为未知**）、签发量；
6. **参考证据**：与有效/无效参考的结构相似度、完全一致样本、标签冲突；
7. **吊销状态**：本地版只读缓存/未知；联网版为未吊销/已吊销/查询失败/使用缓存。

综合结论只使用以下中文状态：

- **有效**：本地硬检查通过、在有效期内、Verified Boot State=green、供应状态 APPROVED；标注本地/联网吊销范围。
- **无效（VBS 不通过）**：Verified Boot State=orange（或 yellow/red）即判为不通过，不再作为有效/主备候选。
- **已吊销**：联网版命中 `REVOKED`/`SUSPENDED`（原始状态保留）；本地缓存命中只作强负面/展示。
- **无效**：私钥不匹配、链验签失败、供应状态明确未通过且与无效参考一致等。
- **已过期**：叶证书 notAfter 已过本机当前时间。
- **未生效**：本机当前时间早于 notBefore。
- **格式异常**：XML/证书/私钥无法解析，或输入结构不完整。
- **未知/需人工确认**：资料不足、参考标签冲突、字段语义非标准等。**绝不把未知当作通过。**

当“有效参考”中也有 `NOT_APPROVED`、或日期/标签互相冲突时，工具会同时展示
冲突，不会为了给出漂亮结论而隐藏它。

---

## 7. 主密钥与备用密钥

分组规则：
- 先按 **厂商类别 + 设备类型** 聚合（如 `小米 / PHONE`、`OnePlus / PHONE`、`其他 / TABLET`）；
- 只有 **DeviceID 完全相同**时，才能确认是同一台设备；否则该组是“候选池”；
- 界面在每个组里显示主密钥、备用密钥、候选排序和明确提示。

排序考虑：本地有效性 → 是否过期/剩余时长 → 完整性 → 供应状态 → 参考匹配 →
设备类型是否为手机 → 置信度 → 异常/风险。

- **无合格主密钥**时显示“无可用主密钥”；
- 证据不足时显示“候选/需人工确认”；
- 重复项不参与主备排序（但保留在总览和映射中）；
- 备用密钥不会因为“有第二条”就自动合格；它必须同样满足主密钥条件。

---

## 8. L0–L10 分层报告

默认批量结果是摘要；点击任意密钥进入详情，服务端按需生成完整分层报告（最深模式）。
详情页每一层都有：标题、给小白的解释、关键事实、证据表、置信度、未知项。

| 层 | 内容 |
|---|---|
| L0 原始层 | 来源、格式、长度、前后缀、分隔符、段数、哈希、重复标记；私钥正文等长脱敏 |
| L1 字符层 | 逐字符、Unicode 码点、可见/分隔/控制/零宽/双向字符；分页 |
| L2 字节层 | UTF-8 字节、十六进制转储、不可打印/空字节、熵、SHA-256 |
| L3 编码层 | PEM/Base64/Base64URL/Hex/URL/Unicode 转义/CBOR 的尝试与失败原因 |
| L4 分段/字段层 | 原始分段起止偏移、XML 结构、证书链、Provisioning 字段、DeviceID 交叉核对 |
| L5 校验层 | 私钥匹配、逐环签名、根证书、时间、完整性清单、未知项 |
| L6 位级/模式层 | 关键公开字节位串、字节熵、重复块、周期特征；只作观察 |
| L7 厂商指纹层 | Google/OnePlus/小米/其他/未知、证据、参考同厂商支持 |
| L8 日期候选层 | 所有日期候选、原始格式、转换后 YYYY-MM-DD、置信度、采用与否、到期规则 |
| L9 参考比对层 | 最近有效/无效样本、相似度、逐特征差异、组拟合、标签冲突 |
| L10 结论层 | 一句话结论、状态、完整性、使用判断、主备角色、证据引用、风险/未知 |

### 隐私/脱敏
- 私钥 PEM 正文在 L0/L1/L2 中以**等长 `*`** 替换，长度、位置、结构不变；
- 私钥标量不进入任何 API/JSON/日志；
- 报告默认不含私钥标量；
- 原始文件仍保留在用户自己的来源位置；工具只读原始文件来生成副本。

---

## 9. 批量、分类与重命名

### 输入方式
1. 粘贴文本（支持整段 XML、PEM、普通文本；多行/空行分组）；
2. 上传多个文件；
3. 选择/拖拽文件夹；
4. 输入本机目录或文件路径（路径由本地服务读取）。

### 自动分类
- 厂商：Google / OnePlus / 小米 / 其他 / 未知；
- 状态：有效 / 无效 / 已过期 / 未生效 / 格式异常 / 未知；
- 设备类型：PHONE / TABLET / 未知；
- 主备：主密钥建议 / 备用密钥建议 / 候选 / 不建议 / 重复项；
- 异常类型：供应状态、参考冲突、设备标识、私钥/证书、重复、日期、格式等；
- Google / OnePlus 合并视图、小米、其他、未知。

### 离线机型库
- `data/device_models.json`：约 **41,900** 条手机/平板机型、约 **3,700** 个品牌（含国内/海外版本与代号别名）；
- 来源：androidtrackers/certified-android-devices（MIT）+ KHwang9883/MobileModels（CC BY-NC-SA 4.0，详见 `data/README.md` 与 `MODEL_DATA_LICENSE.md`）；
- 运行时不联网；机型库仍在详情页提供候选，但**不参与新文件名**，也不会证明设备实际机型或作为设备实测结论。

### 重命名（全批次完成后）
- **时序硬性**：批量导入 → 逐密钥深度解析 → 全批次分析完成 → 预览 → 用户选择方式 → 执行；导入/解析中不改名。
- 格式（v1.3.0 新规则）：**`[厂商]-[日期]-[Verified Boot State]`** + 原扩展名，例如
  `OnePlus-2025-08-01-green.xml`、`Xiaomi-2026-11-01-orange.xml`、`未知-日期未知-未提供.xml`；
- 日期取 RKP Provisioning 的 **System Patch Level**（map[7]，`YYYYMMDD` 显示为 `YYYY-MM-DD`）；
  旧证书没有 map[7] 时回退叶证书到期日期，仍无则写“日期未知”；
- Verified Boot State 取 map[8] 原值：`green`（通过）/ `orange`（不通过）/ `yellow` / `red`；
  缺失或无法识别写“未提供”，不当作通过；
- 厂商标签：Google / OnePlus / 小米 / 其他 / 未知；Google 与 OnePlus 不合并；机型与主备角色不再参与文件名；
- 预览不创建目录、不复制、不改名；显示总数、重名数、VBS 通过/不通过/未知、未知日期/厂商数、未定项；
- 必须显式选择 **复制副本** 或 **直接更改原文件**；关闭/未选择不会执行；
- 原地模式需二次确认并生成轻量备份清单；上传/粘贴输入和单文件多 keybox 标为“未定”，不强行拆原地；
- 副本默认输出 `重命名输出/<任务ID>/`，可填写本机目录；原文件保持不变；
- 支持勾选部分密钥、按 Verified Boot State 筛选与搜索；重名追加 `_2`、`_3`，排他写入不覆盖；
- 输出进度、成功/失败计数、完整映射表；支持 CSV / JSON / Markdown 下载；
- 失败项逐条记录，不中断其他项；重命名不重新解析、不联网查询。

> 默认副本模式最安全、可回滚；只有明确选择原地并二次确认才会修改原文件名。

---

## 9.1 检查记录与自动清空

- 页面新增独立的“检查记录”区块，显示当前批次、有效/过期/主备数量与结果目录。
- **“检测完成后自动清空检查结果”默认关闭**。打开后，检测完成会显示 8 秒倒计时；
  详情/弹窗打开时自动暂停，关闭后继续。也可以随时“取消本次自动清空”。
- 随时可以点“立即清空检查记录”。
- 清空仅移除界面和内存里的本次记录，**不删除**原始密钥、参考文件、日志、
  已导出的报告或重命名副本；清空后刷新页面不会自动恢复该批次。
- 设置弹窗中也有同一个开关，并保存在本机浏览器设置中。

## 10. 自适应并发与性能

### 启动时检测
- 逻辑核心数、物理核心数；
- 总内存/可用内存/内存占用；
- 当前 CPU 负载（短采样）；
- 磁盘可用空间；磁盘介质类型为**可选**，无法可靠获取时明确写“未获取”，不编造 SSD/HDD；
- 任务数量、输入总字节、平均密钥长度、参考库大小。

### 自动规划
- 默认并发不超过逻辑核心的约 75%（低核心数另有上限）；
- 受可用内存预算约束；
- 当前 CPU 负载高时自动降线程；
- 任务少时降线程；
- 低内存时降线程、降批大小；
- 最深模式再降并发；超过 120 个密钥时自动退回摘要，详情/单密钥导出仍可完整深挖；
- CPU 池和 I/O 池分离；分片队列限制待处理任务，形成背压；
- 结果按来源序号 + Keybox 序号排序，不受线程完成顺序影响；
- 单个任务异常/超时被隔离并记录，不会中断整批；
- 支持手动覆盖线程、批大小、解析深度、单分片超时、重试次数。

### 进度
界面显示：阶段、百分比、线程数、批大小、已处理/总数、成功、
失败/异常、吞吐（keys/s）、预计剩余时间、总耗时、运行日志。

### 性能基准
“性能”页可运行少量样本基准，测试 1/2/4/6… 线程及不同批大小，
给出建议配置与理由。基准建议仍会按核心安全比例封顶，不会盲目推荐“全核”。

---

## 11. 导出

- **CSV 总览**：中文表头、UTF-8 BOM，适合 Excel；
- **JSON**：结构化结果、参考库摘要、规则说明；
- **Markdown / TXT**：可读报告；
- **单密钥详细报告**：详情页右上角导出；包含 L0–L10 摘要/表格（超长字符/字节表在界面分页，报告中明确标注截断）；
- 下载通过本地 API 完成，需要页面会话令牌。

CSV 主要列（中文）：密钥编号、**运行模式**、来源名称、厂商、厂商分组、设备类型、状态、
到期日期、剩余/已过期天数、完整性、**吊销状态**、主备建议、置信度、异常摘要、
一句话结论、指纹短号、重复标记、设备ID、到期本地时刻、**吊销来源**、**吊销数据时间**。
重命名映射 JSON/CSV 同样带运行模式、吊销状态与来源。

---

## 12. 安全与隐私边界

- **只绑定 127.0.0.1**，不监听 0.0.0.0；
- 所有 API 需要进程随机令牌；校验 Origin；
- CSP 禁止外部脚本/连接；无 CDN、无字体/图片外链；
- **本地版零外部网络请求**；服务端强制，不依赖前端隐藏；
- **联网版只允许** `https://android.googleapis.com/attestation/status` 的 GET，拒绝重定向；
  不发送 keybox、序列号、私钥或用户数据；失败可回退只读缓存；
- 本地版只读 `缓存/status.json`，绝不写缓存、绝不刷新；`/api/revocation/refresh` 返回 403；
- 不联网校时；
- 不执行解码后的代码；
- XML 拒绝 `DOCTYPE/ENTITY`（防 XXE/实体膨胀）；
- 日志不写密钥正文；UI/报告默认脱敏；
- 参考库只读、只解析一次、所有线程共享；
- 不提供密钥生成、签名、伪造证书、设备刷写或绕过功能；
- 请只分析你有权持有的密钥文件。

---

## 13. UI / 可访问性

- Apple Liquid Glass 取向：半透明毛玻璃、背景流体模糊、折射高光、层次光影、内外阴影；
- Android 表达性风格取向：动态强调色、大圆角、分层信息卡、弹簧动效、流畅转场；
- 动效：环境流体、液态球、渐变扫光、进度波浪、卡片悬浮、主备高亮、层级展开、拖拽反馈；
- 三种显示模式：精美 / 平衡 / 性能；低配浏览器/低内存自动降低模糊与动画；
- 完整 / 减弱 / 关闭动效；同时尊重系统 `prefers-reduced-motion`；
- 深色 / 浅色 / 跟随系统；字号可调；
- 状态同时用图标 + 文字 + 颜色，不依赖颜色单一识别；
- 键盘可操作，模态框有焦点陷阱，`aria-live` 进度，术语悬浮解释；
- UI 仅展示层，不改变解析逻辑与结果。

---

## 14. 已知边界（必须如实说明）

1. 本地版不联网，吊销状态只能是“本地缓存/未知”；联网版只查 Google 官方 status 列表，
   仍不能验证 Play Integrity 实测、封禁策略或设备端运行结果；`SUSPENDED` 按“已吊销”处理但保留原始状态；
2. `NOT_APPROVED`、字段 3/5 的语义并非 AOSP 官方 CDDL 定义，工具按样本推断并明确标“需人工确认”；
3. 设备型号、具体手机身份通常不在 keybox 中，只能按厂商 + 设备类型给出候选池；只有 DeviceID 完全相同才能确认同一设备；
4. 参考标签可能存在采集时快照/例外，工具显示冲突而不是无条件服从标签；
5. 参考文件损坏、缺失、样本不足时自动降级：仍按通用规则解析，未知项保留；
6. 磁盘介质类型为可选检测；无法可靠获取时显示“未获取”；
7. 原地重命名会修改原文件名但不改内容，需二次确认并写备份清单；公开版不含参考样本。

---

## 15. 常见问题

**Q：为什么我已过期/无效的密钥仍在总览里？**
A：总览保留全部密钥并按状态分类；无效/过期不会从批次中消失，方便追溯和映射。

**Q：为什么状态是“未知/需人工确认”，不是“有效”？**
A：常见原因：未提供 Verified Boot State（字段 8）或无法识别、供应状态 NOT_APPROVED 与有效参考冲突、缺少字段、设备类型未知、参考标签冲突、根证书不在本地参考信任锚中。点开 RKP Provisioning 卡片与 L5/L9/L10 可看具体原因。

**Q：为什么 Verified Boot State = orange 直接判无效？**
A：当前检测已加强：字段 8 只有 **green 通过**；**orange 不通过**，yellow/red 也不通过，缺失/无法识别为未知。orange 在 AOSP 中表示供应时 Bootloader 已解锁。它是证书签发时的供应记录，不等于当前开机状态。

**Q：为什么字段 7 的日期不是到期日？**
A：AOSP 明确字段 7 是系统安全补丁级别（YYYYMMDD），不是密钥到期日。到期只看
叶证书 notAfter。

**Q：会不会上传我的密钥？**
A：本地版不会。服务绑定 127.0.0.1，页面与 API 全部本地；本地版代码路径没有 socket/HTTP 调用。
联网版只发送一个无内容的 GET 到 Google 官方吊销列表，不发送 keybox 内容；模式页会明确提示。
你可以用本地版断网运行，或检查会话的 network_events/缓存时间验证。

**Q：重命名会覆盖原文件吗？新的文件名是什么？**
A：默认“复制副本”不会；只有明确选择“直接更改原文件”并二次确认，才会修改原文件名，且同名目标会被拒绝覆盖。v1.3.0 文件名格式为 `厂商-日期-Verified Boot State.xml`，例如 `OnePlus-2025-08-01-green.xml`；日期取 System Patch Level（map[7]），缺失时回退证书到期日期，缺失状态写“未提供”。

**Q：怎么验证工具本身？**
A：运行 `python -m unittest discover -s tests -v`。公开源码不含真实参考库，依赖参考样本的测试会自动 skip；放入自己的参考目录后可完整运行。当前本机 **39 个测试**，覆盖 DER/X.509/
ECDSA/RSA 验签、Attestation 扩展、CBOR、日期规则、参考降级、混合批处理、重复/损坏隔离、
Verified Boot State green/orange/缺失、RKP Provisioning 字段、离线机型库、新命名规则、重命名预览/原地/副本/部分选择/不覆盖、逐证书摘要、CSV 中文表头、HTTP 端到端、强制模式门、本地零网络、吊销四状态/缓存/查询失败。

---

---

## 16. 产品介绍网页与 Windows exe

### 16.1 静态落地页

- 公网页面：<https://kazaf080726.github.io/KeyLens/>
- 公开仓库：<https://github.com/kazaf080726/KeyLens>
- 页面目录：`site/`，纯 HTML + CSS + JS，无后端、无 CDN、无框架依赖；
- 入口：`site/index.html`；可直接部署到 GitHub Pages / Cloudflare Pages / Vercel；
- 公开下载文件：`site/downloads/KeyLens-windows-x64-public.zip`（onedir，推荐）与
  `site/downloads/KeyLens-portable-public.exe`（单文件）；
- **公开版刻意不包含 `有效密钥参考/` 和 `无效密钥参考/`**，避免公开真实 keybox 私钥；
  用户需把自己的参考目录放到 exe 同级；缺失时读取为空，但核心校验仍可运行；
- 页面中的产品截图均来自本工具真实运行截图（`验收截图/`），没有 AI 生成假 UI；
- 页面显示版本、日期、大小、SHA-256、复制校验值、FAQ 与可复现构建命令。

本地预览：

```powershell
python -m http.server 8080 --bind 127.0.0.1 --directory site
# 打开 http://127.0.0.1:8080/
```

### Google 收录（Search Console）

公开地址：<https://kazaf080726.github.io/KeyLens/>。

1. Search Console 添加 **网址前置字元**：
   `https://kazaf080726.github.io/KeyLens/`（不是“网域”，github.io 的 DNS 不可控）；
2. 用根目录的 `google*.html` 验证文件或 HTML 标记验证；
3. **Sitemaps** 提交 `https://kazaf080726.github.io/KeyLens/sitemap.xml`；
4. **URL 检查** → 请求编入索引；
5. 新站通常需要数天到数周；用 `site:kazaf080726.github.io/KeyLens/` 或
   `"KeyLens 密钥解剖台"` 检查，不要反复刷请求。

部署时把整个 `site/` 目录（含 `downloads/`）上传即可；如果下载文件放在 GitHub
Releases，把 `site/index.html` 中两个 `downloads/...` 链接改成 Release 资产直链，并同步
SHA-256 与 `SHA256SUMS.txt`。

### 16.2 构建 Windows x64 exe

环境：Windows 10/11 x64，Python 3.15.2，PyInstaller 6.22.3。

```powershell
python -m pip install pyinstaller==6.22.3
pwsh -File .\build_windows.ps1
```

私用构建（含参考库）使用 `build_windows.ps1`；公开构建（不含参考库）使用：

```powershell
pwsh -File .\build_public.ps1
```

公开构建生成：

```
dist-public/KeyLens/KeyLens.exe
dist-public/KeyLens-portable.exe
site/downloads/KeyLens-windows-x64-public.zip
site/downloads/KeyLens-portable-public.exe
site/downloads/SHA256SUMS.txt
```

每次公开构建成功后会自动执行 `release_to_desktop.ps1`，把成品放到桌面：

```
Desktop/KeyLens-最新版.exe
Desktop/KeyLens-最新版.zip
Desktop/KeyLens 最新版/          # exe、zip、SHA256SUMS、发布信息、官网快捷方式
Desktop/KeyLens 版本存档/<版本-时间>/  # 每次构建留档
Desktop/KeyLens 官网.url
```

私用构建（含参考库）会生成：

```
dist/KeyLens/KeyLens.exe
dist/KeyLens-portable.exe
private-release/KeyLens-windows-x64-full.zip
private-release/KeyLens-portable-full.exe
Desktop/KeyLens 完整版（含参考库，勿外发）/KeyLens-完整版.exe
```

公开版不含参考样本；完整版包含真实 keybox 参考库，只能保存在本机，**不得上传或转发**。

公开源码仓库不包含 `site/downloads/` 中的二进制；请从产品页下载，或运行
`build_public.ps1` 自行构建。
桌面完整版目录带有“勿外发”警告；对外分享请使用 `KeyLens 最新版` 中的公开版。

核心参数：`--onedir --windowed --noupx --icon app.ico --add-data ...`；入口
`app.py` 已调用 `multiprocessing.freeze_support()`，GUI/服务初始化只在
`if __name__ == "__main__":` 下执行。

### 16.3 资源与数据目录

- `web/`、`有效密钥参考/`、`无效密钥参考/` 通过 `--add-data` 打入 `_internal/`；
- 资源路径通过 `keylens/paths.py` 同时处理开发目录与 `sys._MEIPASS`；
- exe 同级目录的“有效/无效密钥参考”优先；缺失时按目录回退到内置副本；
- 输出、日志、重命名、缓存默认在 exe 同级目录；若目录不可写，回退到
  `%LOCALAPPDATA%\KeyLens`；
- 可用 `KEYLENS_DATA_DIR` 覆盖数据目录。

### 16.4 发布校验

当前构建（v1.3.0）：

| 文件 | 大小 | SHA-256 |
|---|---|---|
| `KeyLens-windows-x64-public.zip` | 11.92 MiB | `74b1ac3c899ae92147e8ae3bca90840b78b63b19bd998e63367aff3ba488ed39` |
| `KeyLens-portable-public.exe` | 11.71 MiB | `e701e22a743b023f1d87594006f8389a746c3595b2facdbe1847e04a601666b6` |

已验证：GUI 子系统（无控制台）、首次启动模式门、428 强制门、本地版任务、联网版
官方吊销查询与缓存写入、外部参考优先、内置参考回退、多线程批量、无自我复制进程。
未签名 exe 的 SmartScreen/Defender 提示属于已知分发边界，见页面 FAQ。

---

## 17. 许可

源代码：MIT License（见 `LICENSE`）。  
`data/device_models.json` 机型数据：CC BY-NC-SA 4.0（来源与署名见 `MODEL_DATA_LICENSE.md`）。  
使用前请确认你拥有对相关密钥、参考文件和设备的合法处置权。
