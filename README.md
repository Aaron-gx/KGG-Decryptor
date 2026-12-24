# KGG Decryptor

KGG Decryptor 是一个基于 Tauri 2 的本地音乐格式转换工具。它可以读取本机客户端已经具备播放条件的文件，将 KGG、KGE（酷狗概念版缓存）、KGM、KGMA、VPR、NCM、KWM、传统 QMC 以及旧式 MFLAC/MGG 音乐转换为 MP3 / FLAC / OGG / WAV / AAC / M4A / WMA / DFF，并支持 KRC 加密歌词转换（单个或批量）为标准 LRC。

> 本项目只处理你本机已经具备播放和下载条件的文件，不提供绕过会员、绕过授权或在线破解能力。

## 预览


### 主界面 — 手动解密（日间模式）


![手动解密页面](docs/screenshots/app-decrypt-light.png)

### 自动监控


![自动监控页面](docs/screenshots/app-monitor.png)

### 批量工具（批量解密 + 歌词转换）


![批量工具页面](docs/screenshots/app-batch.png)

### 歌曲库


![歌曲库页面](docs/screenshots/app-library.png)

### 夜间模式


![夜间模式](docs/screenshots/app-dark.png)

## 功能

应用采用侧边栏导航，分为四个功能页面：

### 🎵 手动解密

- 拖拽或点击选择受支持的加密音乐或 KRC 文件，立即处理。
- 音乐自动识别并输出 MP3 / FLAC / OGG / WAV / M4A（按文件头判断，保留原始音质）。
- 可选择导出格式：默认「原始格式」不转码；选「MP3（192 kbps）」会把解密后的音频转码为 MP3。
- KRC 歌词即时转换为标准 LRC（UTF-8 编码）。
- 单文件处理进度与结果实时显示。

### 👁 自动监控

- 一键开关，监听目录，新文件下载完成后自动解密。
- 监听目录、输出目录、导出格式可自定义，支持浏览选择，配置自动记忆。
- 实时动态面板展示每个文件的处理状态（检测 / 成功 / 失败）。
- 运行状态在侧边栏显示呼吸指示灯。

### 📦 批量工具

- **批量解密音乐**：选择来源文件夹和不同的输出文件夹，后台依次处理受支持的音乐文件，实时显示进度和成功 / 失败数量。遇到同名输出时自动追加编号，不覆盖已有文件。
- 批量与目录监控支持 `.kge` 以及安卓客户端的双扩展名文件（如 `xxx.kgg.flac`），与单文件解密使用同一套格式判断。
- 批量沿用「自动监控」页的导出格式设置：原始格式或 MP3。
- **批量转换歌词**：选择 KRC 歌词目录，批量转换为标准 LRC，输出目录可自定义。
- KRC 转换不依赖数据库密钥，任何 KRC 文件（`krc1` 魔术头）均可转换。

### 📚 歌曲库

- 自动定位并解密读取酷狗本地数据库 `KGMusicV3.db`。
- 浏览已下载歌曲：歌名、音质、码率、时长、文件大小、密钥状态。

### 🌗 界面

- 日间 / 夜间双主题，一键切换，自动记住选择（默认日间）。
- 所有解密、转换、数据库读取均在本地完成，不上传任何数据。

## 使用前提

KGG、KGM v5 和部分 KGMA 文件转换依赖酷狗客户端写入本地数据库的解密密钥，因此使用前需要满足以下条件：

1. 你是酷狗会员，且已在酷狗客户端中成功下载过目标歌曲。
2. 酷狗客户端已在本地 `KGMusicV3.db` 数据库中写入该歌曲对应的 `eKey`。
3. 本工具能读取到本机的酷狗数据库和目标 KGG 文件。

**安卓酷狗概念版**（KugouYoung）用户：`.kge` 标准音质缓存文件无需任何密钥，直接拖入即可解密；`.kgg` / `.kgg.flac` VIP 文件的密钥存放在 `/data/data/com.kugou.android.lite/files/mmkv/mggkey_multi_process`（需要 root 权限取出），把它和加密文件放在 exe 同目录即可自动识别。

简单说：酷狗客户端已经能在本机播放、且已经下载过的歌，本工具才有机会转换；数据库中没有对应密钥的文件无法解密。

KRC 歌词转换不依赖数据库密钥。KRC 文件以 `krc1` 魔术头开头，经过固定 XOR 密钥解密和 zlib 解压后，可转换为 UTF-8 编码的 LRC 文本（逐行时间标签已转换为标准 `[mm:ss.xx]` 格式）。

## 支持格式

| 后缀 | 来源 | 密钥要求 |
|---|---|---|
| `.kgg` | 酷狗 Hi-Res | 本机 `KGMusicV3.db`，或安卓概念版 `mggkey_multi_process` |
| `.kge` | 酷狗概念版缓存 | 无需密钥（KGM v3 固定算法） |
| `.kgm` / `.kgma` / `.vpr` | 酷狗 | v5 版本需要 `KGMusicV3.db`，v3 可离线处理 |
| `.ncm` | 网易云音乐 | 文件内置密钥 |
| `.kwm` | 酷我音乐 | 文件内置密钥 |
| `.qmc0/.qmc2/.qmc3/.qmc4/.qmc6/.qmc8` | QQ 音乐传统 QMC | 文件内置密钥或静态掩码 |
| `.qmcflac/.qmcogg/.tkm` | QQ 音乐传统 QMC | 文件内置密钥或静态掩码 |
| `.mflac/.mflac0/.mflac1` / `.mgg/.mgg0/.mgg1/.mggl` | QQ 音乐 | 旧式尾部 ekey 可离线处理；新版 `musicex` 暂不联网取钥 |
| `.krc` | 酷狗歌词 | 固定 XOR + zlib |

## 工作原理

所有加密格式由 `formats.rs` 统一分发：按扩展名路由到对应解码器，解密后根据文件头魔术字节识别真实音频格式并输出。

以依赖本地数据库的酷狗 KGG / KGM v5 为例：

```text
酷狗客户端下载歌曲
       |
       v
KGG / KGM v5 加密文件 + KGMusicV3.db（含 eKey 密钥）
       |
       v
读取并解密本地数据库 -> 提取歌曲 eKey
       |
       v
eKey 经 TEA + Base64 多层推导 -> 得到原始密钥
       |
       v
根据密钥类型选择 MapCipher / RC4Cipher -> 解密音频数据
       |
       v
根据文件头识别格式 -> 输出 MP3 / FLAC / OGG / WAV 等
```

安卓酷狗概念版（KugouYoung）的密钥来源不同：

```text
概念版客户端下载歌曲（在线从 tracker.kugou.com/v6/get_ekey 获取 ekey）
       |
       v
ekey 写入本机 MMKV 文件 mggkey_multi_process（hash -> ekey 键值对）
       |
       v
root 后取出该文件，放 exe 同目录
       |
       v
.kge 缓存文件无需密钥直接解密（KGM v3 固定算法）
.kgg / .kgg.flac 文件按 audio_hash 查 MMKV 中的 ekey 解密
```

不依赖数据库的格式则直接解密：KGM v3 / VPR 使用内置 XOR 链，NCM / KWM 使用文件内置密钥，传统 QMC 与旧式 MFLAC / MGG 使用静态掩码或尾部 ekey（与 unlock-music 算法兼容，musicex 新版明确拒绝离线取钥）。

KRC 歌词转换流程：

```text
KRC 文件（krc1 魔术头）
       |
       v
固定 XOR 密钥逐字节异或 -> zlib 解压
       |
       v
解析原始歌词 JSON -> 逐行转换为 [mm:ss.xx] 时间标签
       |
       v
输出 UTF-8 编码的标准 LRC 文件
```

关键技术点：

- KGG 文件头包含 KGM Magic、音频偏移量和音频哈希。
- `KGMusicV3.db` 数据库经过 AES-128-CBC 分页加密，需要先解密再查询。
- `eKey` 经过 TEA 和 Base64 多层封装，需要推导出原始密钥。
- 解密算法根据密钥长度选择 MapCipher 或 RC4Cipher。
- 输出格式通过音频文件头魔术字节自动判断，例如 `ID3`、`fLaC`、`OggS`。

## 技术栈

- Tauri 2：桌面应用框架。
- Rust：后端解密、文件监听、数据库读取和批量转换逻辑。
- Vanilla HTML/CSS/JavaScript：前端单页界面（无框架依赖）。
- aes / cbc / md-5：解密酷狗本地数据库。
- rusqlite：读取解密后的 SQLite 数据库。
- notify：监听文件系统变更。
- flate2：解压 KRC 歌词内容。

## 项目结构

```text
.
├── README.md                    # 项目说明和使用文档
├── dev.bat                      # Windows 开发模式启动脚本
├── LICENSE
├── docs/
│   └── screenshots/             # 界面截图（README 引用）
└── tauri-app/
    ├── package.json            # Tauri CLI 脚本和前端侧依赖
    ├── package-lock.json
    ├── src/
    │   └── index.html          # 桌面端单页界面
    └── src-tauri/
        ├── Cargo.toml          # Rust 依赖和构建配置
        ├── tauri.conf.json     # Tauri 应用配置
        ├── build.rs
        ├── capabilities/
        │   └── default.json    # Tauri 权限配置
        ├── icons/              # 应用图标
        └── src/
            ├── lib.rs          # 数据库、KRC、监听和 Tauri 命令
            ├── formats.rs      # KGG/KGM/NCM/KWM/QMC/MFLAC/MGG 统一解码器
            └── main.rs         # 应用入口
```

项目中的 `node_modules/`、`dist/`、`src-tauri/target/`、本地数据库和音频文件都属于本地依赖或构建/个人数据，已通过 `.gitignore` 排除。

## 开发

### 环境要求

- Node.js 18+
- Rust stable
- Windows C/C++ 编译环境（MSVC 或 MinGW）

### 安装依赖

```bash
cd tauri-app
npm install
```

### 开发模式运行

Windows 下可直接双击项目根目录的 `dev.bat`（自动处理中文路径和自定义 Rust 安装路径的情况）。

或手动运行：

```bash
cd tauri-app
npm run dev
```

> 注意：如果你的项目路径包含中文或全角字符，且使用 MinGW (GNU) 工具链，链接器可能报错。此时请在纯英文路径下构建，或使用 MSVC 工具链。

### 构建安装包

```bash
cd tauri-app
npm run build
```

构建产物位于 `tauri-app/src-tauri/target/release/`，安装包由 Tauri 输出到对应的 bundle 目录。

`release-assets/` 存放各版本的便携版 EXE 与安装包（本地目录，不进 Git）：v1.2.0 起包含 KGM/KGMA/VPR、NCM、KWM、QMC 系列与旧式 MFLAC/MGG 支持。

## 使用方法

1. 确认客户端已在本机下载目标歌曲（仅 KGG / KGM v5 / 部分 KGMA 需要数据库密钥，其余格式开箱即用）。
2. **手动解密**：拖拽受支持的加密音乐或 KRC 文件到窗口中，立即转换并保存。
3. **自动监控**：设置监听目录（客户端下载目录）和输出目录，开启后新文件自动解密。可在该页选择导出格式（原始格式或 MP3）。
4. **批量工具**：批量解密选择加密音乐所在文件夹和不同的输出文件夹。输出扩展名由解密后音频的实际格式决定（如 MP3、FLAC 或 Ogg），不会重新编码；如需 MP3，把「导出格式」改为 MP3 即可（192 kbps）。歌词转换选择 KRC 目录和 LRC 输出目录。
5. **歌曲库**：查看本地数据库中已下载歌曲的音质与密钥状态。

## 已知限制

- 当前主要面向 Windows 环境。
- 新版 QQ MusicEx MFLAC/MGG 需要 QQ 音乐会话取钥，当前版本明确拒绝此类联网取钥。
- KGG 和 KGM v5 转换必须依赖本地数据库中的对应密钥（桌面端 `KGMusicV3.db` 或安卓概念版 `mggkey_multi_process`）；KRC 歌词转换无此限制。
- 转码为 MP3 会经过「解码 → 重编码」，属于有损二次压缩；原始格式已是 MP3 时会直接输出，不重复编码。
- 转码依赖 symphonia 解码，支持 Ogg Vorbis、FLAC、WAV、MP3、AAC、ALAC；其中多声道（超过 2 声道）音频不支持转码，会提示回退到原始格式。
- 如果酷狗更新加密方案，相关解析逻辑可能需要同步调整。

## License

MIT
