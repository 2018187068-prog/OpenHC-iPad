# Guard 同实例恢复观察的来源

19H422 的 0.3.0 窗口验证了实际 UIKit Start、两次角色消费、直接诊断子进程正常退出和最终回执。目标记录给出的下一缺口是既有 Guard 接入实际 authority、原 lease 和独立恢复前置证据。 [19H422 验收记录](/D:/orcafile/OPENHC-INDEPENDENT-LEAD-RECORD.md:224)

| 门槛 | 已有只读证据与缺口 |
| --- | --- |
| `PREARM` | 历史 USB 取证能核对服务注册和进程状态。2026 年 11 月 26 日的样本记录该窗口的 Apple 服务、BTstack 和恢复终点。2026 年 12 月 4 日快照记录 BTdaemon 和 BTstack job 缺失。当前候选需要同一活动 Guard 的新查询、该事务未启动原 owner、完整的当前服务与冲突进程观察，以及真实 BTstack OFF 状态。现有记录不足以回答此查询。 [历史恢复](/D:/OpenHC-iPad/artifacts/device-validation-20261126/post-power-helper-audit.log:8) · [状态快照](/D:/orcafile/OPENHC-IPAD-FIELD-20261204.md:91) · [准入检查](/D:/OpenHC-iPad/theos/scan-owner/ScanNativeRecoveryCandidate.c:56) |
| 原 lease | Guard 从 `ohc_native_authority_lease_descriptor(a, false, now)` 接收原 Guard 角色描述符。Assembly 从同一 provisioner 取得原 owner 端，按原 binding 校验 control、media、lease 和可信配置。当前链接的描述符 provider 返回 `-1`。 [Guard 入口](/D:/OpenHC-iPad/theos/scan-owner/ScanNativeGuardCandidateMain.c:34) · [Assembly](/D:/OpenHC-iPad/theos/scan-owner/ScanOwnerAssembly.m:6) · [当前 provider](/D:/OpenHC-iPad/theos/scan-owner/ScanNativeAuthorityUnavailable.c:21) |
| `FINALIZED` | Guard 在恢复终态再发起一次独立查询，校验原 binding、Guard incarnation、查询序号、实际原 owner 退出、Apple 服务恢复、BTstack 基线和现场 OFF。原 owner 退出需要同一 Guard 的直接子进程等待结果。现有 USB 记录和 0.3.0 的诊断回执无法给出本次 Guard 的检查点及这些实时联合证据。 [最终查询](/D:/OpenHC-iPad/theos/scan-owner/ScanNativeRecoveryCandidate.c:156) · [样本契约](/D:/OpenHC-iPad/theos/scan-owner/ScanNativeRecoveryCandidate.h:60) |

最小部署改动是由平台负责人在独立诊断候选中指定具名的只读观察者与私有查询通道，并证明它有权从 19H422 获取完整服务和进程视图及现行 BTstack OFF 事实。现有有界 USB 记录可独立复核可见事实。实时观察者须从本次 Guard 的受保护恢复记录关联原 binding 和实例，从同一 Guard 的执行记录取得等待结果，并在收到新查询后有界采集运行环境。当采集失败、超时或绑定无法核对时，接口返回失败。该部署还需同一受信 provisioner 的原 lease 两端和可信配置，分别按已有角色门槛接入。观察候选仅能报告实际取得的预基线与失效拒绝。终态验收需要真实事务完成后同实例的新鲜样本，当前准入继续拒绝。 [接口](/D:/OpenHC-iPad/theos/scan-owner/ScanNativeRecoveryCandidate.h:60) · [USB 取证入口](/D:/OpenHC-iPad/scripts/capture-btstack-session-evidence.py:138)

`python scripts/test-receiver-convergence.py` 使用现有独立宿主测试后端验证来源失联、重放旧查询结果及错误 Guard 实例。三个回归都在原 lease 到期后尝试读取完整恢复结果，随后在关闭观察通道前后尝试再次 Start，确认 fence 保留且原 `ARM` 与 `START` 调用计数不增加。 [回归源码](/D:/OpenHC-iPad/scripts/receiver-convergence-tests.c)
