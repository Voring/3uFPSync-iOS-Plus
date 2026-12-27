- 修复：iOS 16 上点「授权」立刻闪退 —— `com.apple.atc` 要求 TLS，旧代码把 TLS 连接当普通流交给底层库读，第一次读就崩（EXC_BAD_ACCESS）。
- 修复：ATC 的 TLS 必须加在 `lockdownd_start_service` 给出的**同一个** socket 上。1.0.10 重新拨了一次端口，设备直接拒绝，表现为握手后立刻 EOF、`RequestingSync` 发送失败（domain=3 code=-9806）。
- TLS 由系统 TLS 栈完成，客户端证书取配对文件里的 `HostCertificate` / `HostPrivateKey`；ATC 报文格式、step3、AFC 上传、安装流程不变。
- `installation_proxy` 若同样要求 TLS，走同一条 TLS 通道。

装法：安装后导入传统配对文件 → 免 VPN 直连 → 授权。
