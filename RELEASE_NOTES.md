## 1.0.14

与 1.0.13 相比：

- 修正 TLS 参数写入：改用 CFNetwork 的真实常量 `kCFStreamSSLIsServer` / `kCFStreamSSLValidatesCertificateChain` / `kCFStreamSSLAllowsAnyRoot` / `kCFStreamSSLPeerName` / `kCFStreamSSLCertificates`，并记录写入是否成功（`SSL 参数写入 读=是 写=是`）。1.0.13 及之前用字符串键，设备端表现为 `errSSLXCertChainInvalid (-9807)`，即证书链校验仍是默认开启。
- 去掉 `kCFStreamPropertySocketSecurityLevel` 的调用：在 SSL 参数之后设置它会重置 SSL 配置，等价于把校验恢复成默认。
- 新增 Network.framework 兜底通道：CFStream 通道握手失败时，自动用主机的 Network 栈对同一服务端口重新拨号建 TLS（带配对记录的主机证书、跳过服务端证书校验、最低 TLS 1.2），并在日志里标注走的是哪条通道。
