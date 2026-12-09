# RD8P 固件逆向笔记（Redmi Buds 8 Pro）

> 仅记录格式分析与结论，不包含任何官方固件/APK 二进制。

## 1. .bin 容器格式（已验证，可无损解包）

```
0x00  27 17 50 e3        魔数
0x04  12 36 / 13 83      版本号 BCD（1.2.3.6 / 1.3.8.3）
0x06  00 2f 21 46 ...    其它头字段（0x0a-0x0d 两版不同，含义待查）
0x12  重复若干块：[00][len24 BE][LZMA-alone 流]
      LZMA 头：5d 00 00 00 04 + 8 字节 ff（未知大小，带结束标记）
      每块解压后固定 128KiB，共 37 块 → 4,777,736 字节
尾部  "CRC32_OF_IMAGE=0x00000000" + TOTA/Mijia 头 + 2 张证书 + ECDSA 签名（1366 字节）
```

- 官方版与民间版的尾部（含签名）逐字节相同 → 民间版没有重新签名，设备端校验已被补丁绕过。
- CRC32 字段为 0，未参与校验。
- 重新打包 = 头 + 逐块 LZMA(128KiB) + 原样尾部。

## 2. 解压后镜像（4.78MB）

- 平台：恒玄 BES（日志含 `anccfg_loadfrom_audsec`、`pctool_anc_config_t`、`audio_section_*`），ARM Cortex-M Thumb2。
- 加载基址：`0x2c018000`（镜像偏移 0 ↔ 该地址，由字符串指针统计得出，14762 命中）。
- 官方 1.2.3.6 与民间 1.3.8.3 解压镜像仅 52 处差异、约 2.7KB：
  - `0xa77e0` 起 2217 字节：覆盖原数据区作为代码洞（code cave），`0xa84c0` 起有补丁代码
  - 多处 `BL` 被改写为跳入代码洞
  - `0xead6c`、`0x1165b4`、`0x1166a0`：函数入口改为 `movs r0,#1; bx lr`（恒返回 1，疑似签名/权限校验）
  - 若干处条件分支改 NOP
  - `0x4055ac`：指针表改写

## 3. ANC 相关结论

- 镜像内是 ANC **控制代码**（`app_anc_*`、`anc_mailbox`、AANC 自适应增益、`app_anc_table_*`）和 PC 工具通道（`ANC_WRITE_DATA`、`ANC_FIR_WRITE_DATA`）。
- ANC **滤波器系数不在 OTA 镜像里**：运行时通过 `load_audio_cfg_from_audio_section` / `anccfg_loadfrom_audsec` 从 flash 的 audio section 分区读取；镜像里扫到的 float 表都是 FFT 旋转因子/窗函数/插值表。
- 第三方 APK（MXGA）只改用户 10 段 EQ（492 字节槽位：`gain,freq,Q,enable` 的 float 结构），ANC 仅作为测量条件出现，并不碰 ANC。

## 4. 待办 / 需要的输入

- 取得设备 audio section 实际内容（或 ANC 默认配置结构）
- 反汇编 `_anc_cmd_control`（`0x132560` 附近）确认 `pctool_anc_config_t` 布局
- 需要测量（外置假人/麦克风）才能对 FF/FB 滤波器做有依据的调整
