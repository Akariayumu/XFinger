# XFinger — X-STATION V2 电源键一体指纹锁屏免密解锁

面向 [X-STATION V2](https://github.com/Akariayumu/xstation-v2-hackintosh)（Intel Tiger Lake-UP3 `i7-1165G7` + 实体电源键一体式敦泰 FocalTech `FTE3600` / `FW9369` `64×80` SPI 指纹传感器）的原生 macOS 锁屏免密解锁套件。

无需安装完整 `Xcode.app`，不依赖 Homebrew / Meson / GLib，也不侵入系统 PAM 或 `AuthorizationDB`，仅使用 Xcode Command Line Tools（`clang` + `swiftc`）数秒即可完成编译与安装。

## 核心特性

- **专为 `3.2 × 4.0 mm` 窄侧边电源键定制的录入与识别算法**：
  - **12 步智能空间去重与连通拼图录入**：自动拦截 `< 0.42 mm` 原地重复按压与窄边擦碰，引导围绕常用握持中心构建连通指纹拼图；单次轻触面积偏小时自动在手指未抬起时延迟 `45 ms` 补采贴稳帧；
  - **`35 ms` 触碰贴稳 + 单次按压最多 3 帧连拍匹配**：消除手指刚接触窄电源键边缘时的抢拍模糊，单次按压 `< 250 ms` 闭环；
  - **`3×3`（`192×240`）跨样本拼接马赛克 + 最高 32 槽位自适应学习**：手指落在相邻样本接缝处时自动刚性拼接邻域画布联合比对；日常每次成功识别新边缘角度都会像 Touch ID 一样自动扩充模板（最高 32 个子样本）；
  - **FW9369 基线异常冷重启自愈**：手指抬起划过传感器边缘引发 `UNDEFINED_NEIGHBORHOOD` 基线异常时自动复位恢复，不中断录入或解锁会话。
- **电源键面板与平板生态无缝联动**：
  - 联动 `PowerKeyDialog`：锁屏态与指纹解锁后 `2.5 秒` 冷却窗口内自动屏蔽关机弹窗；
  - 联动 [ScreenBoard](https://github.com/Akariayumu/ScreenBoard-for-Mac)：解锁进入桌面瞬间自动收起锁屏系统辅助键盘；
  - **零静置功耗**：桌面解锁常态下传感器完全断电休眠，`xfingerd` 与 `XFinger.app` 常态 CPU 占用 `0.0%`，不影响电池 S0ix `99% PC8` 现代待机。
- **四重门禁安全模型**：
  - `xfingerd` 仅在同时满足以下 4 项条件时才向客户端单次释放密码，且释放前经 `OpenDirectory` 实时核验密码有效性（系统改密后绝不误输旧密码锁死账户）：
    1. Unix Socket 对端进程 UID 与当前活跃物理控制台 UID 一致；
    2. `IOConsoleUsers` / `CGSession` 确认当前屏幕处于真实锁屏态；
    3. 对端实时 PID 通过 `SecCodeCopyGuestWithAttributes` 代码签名叶子证书固定校验；
    4. 当前锁屏周期累计未识别次数 `< 5` 次（满 5 次或自动输入连续 2 次未解锁立即熔断回退手输密码）。
  - 登录密码仅加密托管于 `/Library/Keychains/System.keychain`（ACL 绑定签名后的 `xfingerd`）；虚拟按键通过私有 `CGEventSource(.privateState)` + `UCKeyTranslate` ASCII 布局注入，严禁任何 `Command` 修饰键，注入后立即 `memset_s` 清零内存。

## 架构组件

1. **`FocalTechSPI.kext`**（位于 [`xstation-v2-hackintosh/src/FocalTechSPI/`](https://github.com/Akariayumu/xstation-v2-hackintosh)，`LicenseRef-MITNC-1.0`）：驱动 `00:1e.3`（`8086:a0ab`）Intel LPSS GSPI #1（`120 MHz` M/N 分频 + GSPIv2 `CS_0_POL` 片选保持）与 `FPNT._CRS` Reset / 独立 Pad 级 `GPP_E3` 边沿中断，内建 `D3hot` S0ix 电源管理与仅限 `root` 的独占共享内存 `IOUserClient`。
2. **`libfte3600core.dylib`**（`vendor/fte3600/`，`LGPL-2.1-or-later`）：独立动态库封装 `SamSeven777/libfprint-fte3600` 纯 C 传感器协议栈与 `sam7-brisk` 匹配核心。
3. **`xfingerd`**（`Sources/Daemon/`，`LicenseRef-MITNC-1.0`）：按需唤醒传感器的 `root` LaunchDaemon，管理 `/var/db/xfinger`（`0700`）指纹模板与 `System.keychain` 密码托管。
4. **`XFinger.app`**（`Sources/App/`，`LicenseRef-MITNC-1.0`）：菜单栏与设置窗口 LaunchAgent，支持指纹录入/重命名/删除、连续触碰测试、登录密码校验托管及亮屏/关屏/S0ix 唤醒自动解锁。
5. **`xfingerctl`**（`Sources/CLI/`，`LicenseRef-MITNC-1.0`）：命令行硬件探针（`hwinfo` / `probe` / `capture` / `enroll` / `verify`）。

## 编译、测试与安装（在 Mac 上）

前提：已通过 OpenCore 加载 `FocalTechSPI.kext`（建议先使用 `stage_usb_efi.py --extra-kext` 在外置测试 U 盘验证）。

```bash
# 运行全量单元测试（C 核心 + Python 脚本 + Swift Daemon/App 状态机）
bash scripts/run-tests.sh

# 一键生成自签名开发证书、提取校验原厂固件（若需要）、编译签名并安装启动项
bash scripts/install.sh
```

首次安装后，打开 **「系统设置 → 隐私与安全性 → 辅助功能」** 勾选允许 `/Applications/XFinger.app`（用于向锁屏密码框发送按键；后续使用同一本机开发证书重新编译无需重复授权）。然后打开 `/Applications/XFinger.app` 完成指纹录入与登录密码校验托管即可。

### 卸载

```bash
bash scripts/uninstall.sh          # 卸载守护进程与应用（保留已录入模板）
bash scripts/uninstall.sh --purge  # 同时清除 /var/db/xfinger 模板目录
```

## 许可证

本仓库上层守护进程、应用、CLI 与构建脚本采用 [MITNC-1.0](LICENSE)（MIT + NO CLAUDE，`LicenseRef-MITNC-1.0`）许可证；`vendor/fte3600/`（独立编译为动态库 `libfte3600core.dylib`）派生自 [`SamSeven777/libfprint-fte3600`](https://github.com/SamSeven777/libfprint-fte3600)，采用 `LGPL-2.1-or-later` 许可证（详见 `vendor/fte3600/COPYING` 与 `vendor/fte3600/UPSTREAM.json`）。
