# ERP 自动脚本

[在 Tampermonkey 中安装或更新](https://raw.githubusercontent.com/zhihuibowenjizo/erp-userscript/main/erp.user.js)

## 首次使用

1. 安装后刷新 ERP 主页面。旧版用户先处理完手头的单据，再刷新并重新打开相关窗口。
2. 点击左下角的「ERP 自动脚本 · 解锁」，粘贴维护者提供的脚本解锁码，点击「解锁并使用」。

只在可信的电脑和已核对的 ERP 网址输入专用解锁码。请勿输入 ERP 登录密码或 GitHub 密码。

## 后续更新

油猴通过 [版本文件](https://raw.githubusercontent.com/zhihuibowenjizo/erp-userscript/main/erp.meta.js) 检查更新。开启自动安装后，使用相同密钥的后续版本会沿用本机的解锁状态。完成当前操作后刷新页面即可切换版本。

更换浏览器、清除脚本存储或更换密钥后需重新解锁。若要让浏览器忘记解锁状态，可在主页面的油猴菜单选择「忘记本机 ERP 解锁状态」。该操作也会使待填批次失效，已填进 ERP 的表单仍需自行核对。

## 发布说明

从 0.4.0 起，业务程序与站点参数加密后一起发布，不需要另选配置文件。脚本头、解锁逻辑、密码学库和版本信息仍公开。早期版本保留在 Git 历史中。

发布包使用 PBKDF2-HMAC-SHA256 和 XChaCha20-Poly1305。解锁程序在本机验证密文、版本和站点，再启动随包附带的程序。解锁不向服务器发送解锁码。若浏览器的内容安全策略禁止动态编译，脚本会停止并提示。

油猴会保存可复用的派生密钥。拥有该浏览器配置文件或解锁码的人可能读取解密后的内容。请妥善保护浏览器、脚本备份和仓库写入权限。不要向仓库或议题上传解锁码、业务源码、内部配置或业务截图。

解锁程序内置 [@noble/ciphers](https://github.com/paulmillr/noble-ciphers) 和 [@noble/hashes](https://github.com/paulmillr/noble-hashes)，许可声明随脚本分发。
