# PDGuardianCrack

PD 快充守护（`com.mallin.pdguardian`）RootHide / roothide arm64e 版本的自动化破解构建。

- 上游包：CI 自动从 `mallinrepo.pages.dev` 拉取最新的 `iphoneos-arm64e` 包（RootHide 布局，rpath 含 `.jbroot`）；也可把包放进 `upstream/` 作为离线兜底
- 产物：`PDGuardianCrack-<版本>-roothide-arm64e.deb`，`Architecture: iphoneos-arm64e`
- 构建：GitHub Actions（ubuntu-latest，纯 Python，不需要编译工具链）

## 原理

1. **授权协议**（`com.mallin.license.p256-json.v1`）
   - token = `PDG1.<base64url(payload)>.<base64url(sig)>`
   - payload 必须是 NSJSONSerialization 排序后的规范 JSON：
     `{"device":"<64hex>","exp":0,"iat":<int>,"id":"<32hex>","product":"com.mallin.pdguardian","v":1}`
   - `device = SHA256("com.mallin.pdguardian/device/v1" + 0x00 + 序列号)`（序列号只保留 A-Z0-9）
2. **验签位置**：`pdguardiand` 与 `PDGuardianPrefs` 都通过导入的 `SecKeyVerifySignature` 验签。
   CI 用 `scripts/machopatch.py` 按 **符号名** 找到 `_SecKeyVerifySignature` 的导入桩，
   在 arm64/arm64e 两个切片写入 `mov w0,#1; ret`，再用 `ldid` 重新签名（保留原 entitlements）。
   因为按符号定位，不依赖偏移，新版本通常无需改代码。
3. **授权生成**：`licensegen/pdglicensegen.py` 在 postinst 里运行，
   通过 ctypes 调 `libMobileGestalt` 取序列号 → 算摘要 → 生成规范 JSON/token →
   写 `/var/mobile/Library/Preferences/com.mallin.pdguardian.license.plist`（`exp=0` 永久）。
   daemon 启动前写好即可，无需联网。
4. 重新打包：保留上游 control/prerm/postrm，版本号加 `-crack1`，重算 md5sums。

## 目录

```
licensegen/pdglicensegen.py   设备端授权生成器（python3.9，ctypes）
scripts/machopatch.py         符号级 stub 补丁（classic dyld info / chained fixups）
scripts/build_package.py      下载→解包→打补丁→签名→打包
scripts/verify_deb.py         产物结构校验
scripts/upstream_version.py   解析 upstream/ 或插件源版本
.github/workflows/build.yml   Ubuntu CI
upstream/                     可选：离线兜底的上游 deb
```

## 构建

Actions → **build-crack** → Run workflow：

- `version` 留空 = 用 `upstream/` 里最新版本；
- `force` 勾上 = 同版本也重跑；
- `deb_url` 可指定新包的直链（不必提交到仓库）。

产物在 **Release `crack-v<版本>`** 和 Artifact 里。

本地构建（有网/无网均可，`upstream/` 有包就行）：

```bash
python3 scripts/build_package.py --licensegen licensegen/pdglicensegen.py --out out
python3 scripts/verify_deb.py out/PDGuardianCrack-*.deb
```

签名默认用 PATH 里的 `ldid`；没有 ldid 时可用 `--skip-sign`（仅调试）。
在越狱设备上可用 `--sign-remote root` 借用设备的 ldid（会 scp 到 `/var/tmp` 签完取回）。

## 新版本适配

1. 直接运行 Actions（`version` 留空，自动拉取最新版）；
2. 若 CI 拉不到源，把 `com.mallin.pdguardian_<版本>_iphoneos-arm64e.deb` 放进 `upstream/` 提交后再运行；
3. 只要 plugin 仍用 `SecKeyVerifySignature` 验签且 token 协议还是 v1，构建即可用；
   如果协议升级（例如 `v2`、字段变化），改 `licensegen/pdglicensegen.py` 的 payload 构造即可。

## 产物校验

- `pdguardiand` / `PDGuardianPrefs` 两个切片：`slots=1`、`remaining=[]`；
- `control`：`Architecture: iphoneos-arm64e`、`Version: <上游>-crack1`；
- postinst 在 `set -e` 之前调用生成器；
- 设备端测试：`python3 pdglicensegen.py --print` 输出 `digest=...`（应与 daemon 算法一致）。

> 仅供个人备份/学习，请支持原作者。安装前建议先卸载官方版本。
