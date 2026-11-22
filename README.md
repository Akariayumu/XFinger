# XFinger — X-STATION V2 电源键一体指纹锁屏免密解锁

面向 X-STATION V2（Intel Tiger Lake-UP3 `i7-1165G7` + FocalTech `FTE3600` SPI 传感器）的轻量级原生 macOS 锁屏指纹解锁套件，零 Homebrew / Meson / GLib 依赖。

## 架构组件

1. **`FocalTechSPI.kext`**（位于 `xstation-v2-hackintosh/src/FocalTechSPI/`，`BSD-3-Clause`）：驱动 `00:1e.3` (`8086:a0ab`) LPSS GSPI #1 与 `FPNT._CRS` Reset/IRQ GPIO，内建 `D3hot` S0ix 现代待机电源管理与仅限 `root` 的独占 `IOUserClient`。
2. **`libfte3600core.dylib`**（`vendor/fte3600/`，`LGPL-2.1-or-later`）：封装固定提交的 `SamSeven777/libfprint-fte3600` 纯 C99 传感器协议栈与 `sam7-brisk` 匹配算法。
3. **`xfingerd`**（`Sources/Daemon/`，`BSD-3-Clause`）：按需唤醒传感器的 `root` 守护进程（桌面常态 `0%` CPU），管理 `/var/db/xfinger` 模板与 `System.keychain` 登录密码托管，执行四重门禁校验。
4. **`XFinger.app`**（`Sources/App/`，`BSD-3-Clause`）：菜单栏与设置窗口 Agent，支持 8 步指纹录入、S0ix 深睡唤醒顺势停留识别、联动 `PowerKeyDialog` 2.5 秒冷却防误弹及 ASCII 键盘布局安全密码注入。

## 构建与测试

```bash
# 运行本地与远程测试机全量单测
python3 -m unittest Tests/test_extract_firmware.py Tests/test_xfingerctl.py
bash scripts/remote-build.sh --test

# 在测试机编译打包 build/XFinger.app、build/xfingerd、build/xfingerctl
bash scripts/remote-build.sh
```
