# Notepad4 WebDAV 扩展

为 [zufuliu/notepad4](https://github.com/zufuliu/notepad4) 增加 WebDAV 客户端功能的补丁：可在编辑器内直接从 WebDAV 服务器（坚果云 / Nextcloud / TeraCLOUD 等）打开、编辑并保存文件。

> 本项目是基于 zufuliu/notepad4（BSD 3-Clause）的第三方修改，非原作者官方版本。

## 下载（免编译）

已编译好的 Windows x64 便携版见 [Releases](https://github.com/septwolf1/notepad4-webdav/releases)：下载 `Notepad4-26.12-WebDAV-x64.zip`，解压即用（内置简体中文语言包）。

## 功能

- 菜单 `File > WebDAV`（中文界面：`文件 > WebDAV`）：
  - **Open from WebDAV...**（从 WebDAV 打开）
  - **Save to WebDAV**（保存到 WebDAV）
  - **WebDAV Settings...**（WebDAV 设置）
- 设置对话框带 **Test Connection** 测试连接；密码经 Windows DPAPI 加密后以 Base64 存入 `Notepad4.ini` 的 `[WebDAV]` 段，不明文保存
- 远程文件浏览对话框：文件夹导航、刷新、新建文件夹（MKCOL）、文件名输入
- 远程文件下载到本地缓存 `%LOCALAPPDATA%\Notepad4\WebDAV\...` 并与当前文档绑定：
  - `Ctrl+S` 保存时自动 PUT 上传
  - `F5`（还原 / Revert）先从服务器重新 GET 最新版本再载入
  - 标题栏显示 `文件名 [WebDAV: /远程路径]`
- 支持 Basic Auth、重定向、UTF-8 百分号编码中文/空格路径、HTTP 409 自动创建父目录、401/403/404/409/507 及网络错误的中文提示
- 简体中文界面翻译；其余语言提供英文占位资源
- 仅使用系统库 `winhttp.lib`、`crypt32.lib`，无第三方依赖

## 文件说明

| 文件 | 说明 |
|---|---|
| `webdav-notepad4.patch` | 完整补丁（基于上游 commit `42ef5ce`，19 个文件，+3285 行） |
| `src/WebDav.h` / `src/WebDav.cpp` | 新增的 WebDAV 模块源码（约 1900 行） |
| `License.txt` | 上游 BSD 3-Clause 许可证原文 |

## 应用补丁并编译

```bat
git clone https://github.com/zufuliu/notepad4.git notepad4
cd notepad4
git apply --3way ..\webdav-notepad4.patch

rem 编译主程序（需要 Visual Studio 2022 及 C++ 工具链）
build\VisualStudio\build.bat Build x64 Release 1

rem 编译语言资源 DLL（含中文界面）
cd locale
build.bat Build x64 Release 1
```

产物：
- `build\bin\Release\x64\Notepad4.exe`
- `build\bin\Release\x64\locale\zh-Hans\Notepad4.dll`

把 `Notepad4.exe` 和 `locale\` 目录一起放到同一文件夹即可使用；程序会按系统界面语言自动加载 `locale\<语言>\Notepad4.dll`。

> 如果编译时报 `MSB6001` 或代理相关错误，请先清除环境变量中的 `HTTP_PROXY` / `HTTPS_PROXY`（大小写重复会导致 cl.exe 报错）。

## 使用（以坚果云为例）

1. `File > WebDAV > WebDAV Settings...`
   - Server URL：`https://dav.jianguoyun.com/dav/`
   - User name：坚果云账号邮箱
   - Password：坚果云网页端「账户信息 → 安全选项 → 添加应用密码」生成的应用密码
   - Remote folder：`/Notepad4/`（不存在时首次保存自动创建）
2. 点 **Test Connection**，提示成功后确定
3. 编辑内容后 `File > WebDAV > Save to WebDAV` 输入文件名保存；之后 `Ctrl+S` 自动上传，`F5` 拉取服务器最新版本
4. `File > WebDAV > Open from WebDAV...` 浏览并打开远程文件

## 已知限制

- 同一时刻只跟踪当前文档的远程绑定；绑定关系不跨会话持久化
- 单文件上限 64 MB
- 整文件 PUT 覆盖，未做 ETag / 冲突合并（多人同时修改同一文件以最后保存者为准）
- 其他语言（de/fr/it/ja/ko/pl/pt-BR/ru/sl/zh-Hant）暂为英文占位文本，欢迎补充翻译

## 许可

BSD 3-Clause，详见 `License.txt`。原 Notepad4 版权归 Zufu Liu 及所有贡献者所有。
