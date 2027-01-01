# meow-rs 架构重构规格书：代码量减半与全链路性能翻倍（Architecture v2: Lean & 2x）

- **状态**：Rev 4（M3.1 实测对账版：全仓 20 Crate 源码级审计 + 真实模块行数/类型名/安全 BoringSSL 边界精确对齐 + 协议/配置/API 兼容性与安全回归深度加固）
- **基线版本**：`v0.34.2`（`main` @ `387a890e`）
- **仓内路径**：`docs/specs/architecture-v2-lean-2x.md`
- **目标定量门槛**：
  1. **代码规模**：全仓 Rust 生产源码（`272,529` 行）压降 **>= 50%**（目标 `121,840` 行，`-55.3%`）；全仓测试与基准代码（`345,251` 行）压降 **>= 50%**（目标 `136,100` 行，`-60.6%`）；全仓 Rust 总行数由 `617,780` 行收敛至 `257,940` 行（**`-58.2%`**），同时退役 `63,479` 行内嵌 `lwIP` C/H 代码与 `32,887` 行镜像重复脚本。
  2. **数据面与控制面性能**：在 **100% 保持现有线协议矩阵、脏订阅弱类型兼容、REST/WebSocket 控制面契约、外部嵌入方公共 API 与跨平台矩阵**（Linux / macOS / Windows / Android / iOS / OpenWrt 含 MIPS32 无 64 位原子目标）且 **零安全边界退化** 的前提下，核心工作负载（`W1` 小包/大流吞吐、`W3` 建连速率、`W4` DNS QPS、`W5` 规则匹配吞吐、UDP 转发 PPS、QUIC/H3 加密吞吐、万节点订阅解析与热重载速度）实现 **>= 2.0x** 提升，尾延迟（`p99`）与稳态活跃连接内存开销下降 **40%–65%**。
  3. **架构与安全不变量**：严格满足 `ADR-0001`（`meow-transport` 零内部依赖且零服务端监听/套接字绑定符号）、`ADR-0006`（基准吞吐/延迟门禁）、`ADR-0007`（Stripped 二进制体积硬上限）、`ADR-0008`（转发热路径零堆分配与 `MemoryReclaimer` 驻留回收）、`ADR-0009`（严禁未预算外部依赖回流）、`ADR-0010`（三态 `clippy -D warnings`）、`ADR-0011`（核心结构体字节预算）、`ADR-0013`（双栈与逐记录 Owner `HTTPS`/`SVCB` FakeIP 防漏）、`ADR-0014`/`0015`（Logbook 与 Traffic Ledger 结算语义），以及全套安全防线（`meow-common` 唯一出站 Socket 保护隘口、RFC 9112 防 HTTP 走私、SS 认证后盐值防重放与抗主动探测吸干、SIP022 漫游防劫持、远程订阅防 RCE/路径穿越/静默降级、QuickJS 每次调用独立运行时隔离、控制面常量时间鉴权与防 DNS Rebinding）。

## 1. 全仓审计基线与总体量化账本

对全仓 710 个 `.rs` 文件（修正文件头部 `#[cfg(test)]` 导入导致的统计偏移，按真实测试模块边界核算）及非 Rust 资产的逐模块审计表明，`meow-rs` 当前规模膨胀与性能损耗源于**同构子系统的多套平行实现**与**全仓一刀切 `opt-level = "z"` 编译退化**，而非协议兼容或安全防御本身的必要复杂度：

1. **两套完整用户态 TCP/IP 协议栈并存**：`meow-lwip`（`63,479` 行 C/H + FFI，连 Linux `tun.stack: system` 亦挂载其作为分片与 ICMP 旁路引擎）与 `meow-wgstack`（`smoltcp 0.13` + `SparseSocketBuf` + `TcpTxPacer`）。
2. **五套独立的 `quiche` UDP 事件循环与四套重复 TLS 构建器**：分散于 `http3_client`、`hysteria2`、`tuic`、`masque` 与 `meow-dns/src/quic.rs`，且全部缺失 Linux `UDP_SEGMENT`（GSO）、`UDP_GRO` 与 `recvmmsg`/`sendmmsg` 批量收发。
3. **七套独立入站 UDP 会话表与六处复制粘贴的路由拨号流水线**：分布在 `meow-listener` 各协议中，每条活跃流独占 `64 KiB` 堆缓冲与双 `mpsc` 协程跳数。
4. **双层规则表达与重复求值器**：`meow-rules` 先分配 ~25 种 `Box<dyn Rule>` 对象树，`meow-tunnel/src/rule_ir.rs`（`5,961` 行）再二次降级为 `40 B` `CompiledSlot` 解释执行，且 `DOMAIN-KEYWORD` 缺少前缀自动机联合上界裁剪。
5. **密码学依赖重影**：二进制已全局静态链接 BoringSSL（含 AES-NI / ARMv8-CE / AVX2 / NEON 汇编），但 `meow-transport`、`meow-wireguard` 与外部 `shadowsocks` Crate 仍引入 `aes-gcm 0.10`、`aes-gcm 0.11`（双主版本共存）、`chacha20poly1305`、`x25519-dalek`、`aes 0.8/0.9`、`pbkdf2`、`des` 等重复纯 Rust 标量密码实现。
6. **配置双阶段 `HashMap<String, Value>` 中转与启动/重载双轨编排**：`proxy_parser.rs`（`4,816` 行手写字典提取）与 `provider_payload.rs`（URI 分享链接先构造 `HashMap<String, serde_json::Value>` 再二次解析）在万节点订阅下制造 `10 万–25 万` 次瞬时堆分配；`meow-app` 启动与 `meow-api` 热重载维护两套独立协调回滚代码。

### 1.1 二十模块代码精简总账（20 Crates -> 18 生产 Crates + 1 测试基座）

*(注：`meow-proxy`、`meow-transport` 与 `meow-listener` 的目标生产行数已显式计入完整保留 Shadowsocks 全加密矩阵/SIP003/防重放、WebSocket 延迟 Early-Data/分半排空唤醒与 `http_proxy.rs` RFC 9112 防走私状态机的真实工程代码预算。)*

| 模块 / 资产 | 当前生产源码 (LOC) | 当前测试/基准 (LOC) | 目标生产源码 (LOC) | 目标测试/基准 (LOC) | 净变化率 (总计) | 核心收敛机制 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `meow-proxy` | 77,498 | 91,049 | 34,650 | 36,000 | -58.1% | 4 套 `quiche` 驱动合一、AEAD/SS（含 AEAD-2022 EIH/流密码/SIP003/防重放）/Mux/Snell 统一、无锁代理组 |
| `meow-config` | 29,220 | 56,760 | 11,800 | 22,500 | -60.1% | 基于 `yaml_tree::SpannedNode` 的零字典借用游标 `YamlMapCursor`（保留脏订阅宽容度与 Fail-Closed 安全守卫） |
| `meow-listener` | 27,346 | 38,053 | 12,500 | 14,800 | -58.3% | 7 套入站 UDP 解复用合一、WG/TS/TUN 入站 Actor 合一、`http_proxy.rs` 栈上零分配 CONNECT 快路径 + 完整保留 RFC 9112 防走私明文状态机 |
| `meow-transport` | 26,891 | 34,919 | 16,800 | 14,600 | -49.2% | 吸收无监听符号 `anytls`（M3.1 实测 `4,266` 生产行 + `1,242` 单测行，合并 `meow-transport + meow-anytls` 净降 `-65.0%`）与特性门控 `QuicCore`；5 套 TLS 伪装共享 `tls_record.rs`；零拷贝全契约 `ws.rs`（~850 行）；BoringSSL `crypto` 门面 |
| `meow-dns` | 16,002 | 20,458 | 7,100 | 8,400 | -57.5% | SIEVE 读锁 `40 B` `CacheEntry`、栈缓冲零分配 A/AAAA 响应合成、逐 RR Owner 防漏 `HTTPS`/`SVCB` 缓存、`quic.rs` 下沉 |
| `meow-common` | 15,791 | 8,208 | 7,400 | 3,600 | -54.2% | 对象安全 `IoStream` + 幂等批量 `PacketIo`；唯一出站 Socket 保护隘口扩展 GSO/GRO；内置 `AtomicSnap`；共享 `sqlite_ring.rs` |
| `meow-anytls` | 14,302 | 13,560 | 0 | 0 | -100.0% | **整包退役（PR #1329）**：删除未使用的 `rustls` 服务端与 `27,862` 行独立分支，以 `4,266` 行生产代码 + `1,242` 行单测（缩减 `80.2%`）的无套接字纯流层模块内聚至 `meow_transport::anytls` |
| `meow-tunnel` | 13,455 | 24,138 | 5,900 | 9,400 | -59.3% | **迁出并删除 `rule_ir.rs`（`5,961` 行）**；12 个 relay 变体收敛为单一状态机；`Statistics` 冷热分片 `Slab` + 64 位无碰撞 UUID + 跨重载驻留 `ProxyIdRegistry` |
| `meow-api` | 10,345 | 23,114 | 5,200 | 9,200 | -57.0% | 热重载编排迁入取消安全 `EngineRuntime`；`/connections` 按 `interval` 分桶惰性广播；`17.5k` 行 `api_test.rs` 表驱动化 |
| `meow-rules` | 8,342 | 8,527 | 4,250 | 3,500 | -54.1% | 吸收 4 遍规则优化器并一步编译为 `16 B` `RuleInstr` 字节码 + `HostPreIndex`，废除 ~25 个 `Box<dyn Rule>` 堆对象，保留 `RuleProvider` 热刷新句柄 |
| `meow-wgstack` | 6,945 | 3,334 | 3,600 | 1,500 | -50.4% | 4 套 Endpoint 合一（严守 `meow-common` Socket 隘口）；接管 TUN L3 用户态栈（含分片/PMTUD/拨号失败 `RST`）与共享 `NetstackInboundActor` |
| `meow-app` | 6,283 | 10,399 | 3,100 | 4,400 | -55.0% | 启动与重载复用同一 `EngineRuntime::apply()` 差分代际切换器；`MemoryReclaimer` 统一纳管工作线程局部缓冲池 |
| `meow-bench` | 4,797 | 1,382 | 2,500 | 650 | -49.0% | 统一场景执行器与统计采样底座 |
| `meow-wireguard` | 4,277 | 2,020 | 2,200 | 950 | -50.0% | 直接基于安全 `boring::aead::AeadCtx`（含 `Algorithm::xchacha20_poly1305()`，**`crypto.rs` 0 处 `unsafe`**，移除 `boring-sys`/`chacha20poly1305`/`aead`）移除双轨分支 |
| `meow-cli` | 3,551 | 1,496 | 1,900 | 700 | -48.5% | 泛型 REST 请求与表格/JSON 渲染器去重 |
| `meow-http` | 3,248 | 2,045 | 1,600 | 950 | -51.8% | 512 条叶证书单飞（Single-Flight）缓存与不可变字节码脚本桥接 |
| `meow-lwip` | 1,992 | 1,978 | 0 | 0 | -100.0% | **整包退役**：连同 `63,479` 行 C/H 源码及 `bindgen`/`cc` 构建链移除，Linux `system` 分片/ICMP 旁路与用户态栈全面收归纯 Rust |
| `meow-trie` | 1,151 | 2,831 | 800 | 950 | -56.1% | 保留 `8 B/node` 扁平 `DomainTrie` 并新增 ~140 行扁平双数组关键字自动机 `KeywordTrie`；以属性测试压缩 `1,932` 行冗余矩阵测试 |
| `meow-quickjs` | 570 | 437 | 280 | 200 | -52.3% | 配置期预编译不可变字节码（`Arc<[u8]>`）+ 每次调用独立 `JSRuntime` 物理沙箱隔离 |
| `meow-module` | 523 | 185 | 260 | 90 | -50.6% | 表驱动指令解析器 |
| `meow-testkit` *(新增 dev)* | 0 | 0 | 0 | 3,500 | 新增共享基座 | 仅 Cargo RFC 2906 纯 `path` `[dev-dependencies]` 链接（`publish = false`，纳入 F5 原始 Socket 扫描且严禁无调用方死代码；M3.1 实装 `316` 行 `LoopbackAnytlsServer` + `tls`，随 M3.2–M3.6 按需渐进收敛至 `<= 3,500` 行） |
| 根目录 `tests/` | 0 | 358 | 0 | 210 | -41.3% | 复用 `meow-testkit` |
| **Rust 总计** | **272,529** | **345,251** | **121,840** | **136,100** | **-58.2%** | **生产源码 `-55.3%`（`-150,689` 行），测试 `-60.6%`（`-209,151` 行）** |
| 内嵌 C/H 源码 | 148,145 | 0 | 84,666 | 0 | -42.9% | 退役 `meow-lwip` 全部 `63,479` 行 C/H，仅保留 Linux/macOS `QuickJS-NG` |
| 镜像 `.mjs`/`.js` 资产 | 65,747 | 0 | 32,860 | 0 | -50.0% | **M3.1 PR #1330 已落地**：`.github/skills` 与 `.claude/skills` 公共实现收敛至 `scripts/agent-skills/` + 60 个 1 行 ESM 包装器（净减 `32,887` 行，兼容 Windows `core.symlinks=false`） |

### 1.2 核心性能指标翻倍目标矩阵

| 基准维度 | 当前实测/代码基线 | 核心瓶颈根因 | 重构目标指标 | 关键加速机制 |
| :--- | :--- | :--- | :--- | :--- |
| **`W1` 4 KiB 小包吞吐 & 加密流吞吐** | `opt-level="z"` 下较 `opt-3` 退化 `-17%`；WS/VLESS/VMess 存在每块拷贝 | 全仓 `opt-level="z"` 禁用内联与向量化；`ws.rs` `tungstenite` 双重刷新与拷贝；9+ 出站缺失 `WriteBytes`/`into_split` | **>= 2.0x**（单流加密 WS/H2/AEAD） | 热路径分层 `opt-level=3`；全出站实现 `IoStream` 零拷贝就地头部预留 + 回收池 + 双任务全双工拆分；Unix 裸 FD 自动 `splice` |
| **`W2` 握手+回显 `p99` 尾延迟** | 单跳 `179.8 µs` / 双跳 `298.4 µs`（加密链受框定分配与锁拖累） | `ProxyAdapter`/`ProxyPacketConn` `#[async_trait]` 每次调用堆分配；代理组多层 `RwLock` 竞争；TLS BIO 临时缓冲释放重分配 | **下降 45%–55%** | RPITIT/栈轮询消除热路径 `Box<dyn Future>`；代理组无锁代际快照；`boring_stream` 定上限缓冲复用 |
| **`W3` 并发建连速率 (`conn/s`)** | 双跳 `9,863 conn/s`；每次建连触发 6 张并发映射表操作 | `Statistics` 每次建连生成 `Uuid::new_v4`、格式化 RFC3339 字符串并写入 `DashMap`；`http_proxy` CONNECT 多次 `Vec` 分配 | **>= 2.1x**（`> 20,000 conn/s`） | 冷热分离 16 分片 `Slab<ConnSlotHot>`（`64 B` 单缓存行，64 位单调序号惰性格式化 RFC4122 UUIDv4）；栈上 `[u8; 8192]` 零分配 CONNECT 快路径 |
| **`W4` DNS 吞吐 (`QPS`) & 延迟** | 16 分片 `Mutex<LruCache>` 命中抢写锁；`parse_question`/`build_response` 每查询分配 `String`+`Vec`；`HTTPS` 记录零缓存 | `DnsCache::get_lookup` 更新 LRU 抢排他锁；栈外分配响应缓冲；现代客户端并发 `QTYPE=65` 每次穿透上游并起异步任务 | **>= 2.8x QPS**，缓存槽体积 **-44%** | `RwLock<ClockCache>`（SIEVE 读锁原子置位，`40 B` `CacheEntry`）+ `[u8; 1232]` 栈上零分配 0x20 原样回显合成 + 逐 RR Owner 动态剥离 `HTTPS`/`SVCB` 缓存 |
| **`W5` 规则匹配吞吐 (`n=500..10k`)** | `opt-level="z"` 下 `n=500` 耗时 `3.92 µs`（比 `opt-3` 慢 `2.9x`） | `CompiledSlot` `40 B`；多条 `DOMAIN-KEYWORD` 线性子串扫描；`Rematch` 运行期按 `'/'` 切分；`opt-level="z"` 惩罚 | **>= 2.5x–3.2x**（`n=500` `< 1.1 µs`） | `meow-rules`/`meow-trie` `opt-level=3` + `16 B` `RuleInstr` + `DomainTrie`/`KeywordTrie` 联合 `0..scan_end` 前缀裁剪 + 预解析跳转块 ID |
| **UDP 转发 & QUIC/H3 吞吐** | QUIC 出站与 7 类入站 UDP 均为单包 `recv_from`/`send_to`，12+ 出站缺失 `PollPacketConn` | 无 `UDP_SEGMENT`（GSO）/`UDP_GRO`/`recvmmsg`；入站每流 `64 KiB` 缓冲 + 双 `mpsc` 通道跳数；每包 `Instant::now()` 系统调用 | **>= 2.2x–3.0x** PPS 与 QUIC Gbps | 经 `meow-common` 受保护 Socket 隘口的五合一 `QuicClientPool` 与七合一 `InboundUdpDemux`（GSO/GRO + `recvmmsg`/`sendmmsg` + 幂等 `PacketIo` + 100ms 原子时钟） |
| **万节点订阅解析 & 热重载** | 每节点构造 `HashMap<String, serde_json::Value>` 再二次提取（10k 节点 `~200k` 堆分配） | `yaml_tree` -> `Value` -> `proxy_parser` 双重物化；`/connections` WS 按客户端重复遍历序列化 | **解析速度 >= 2.5x**，峰值内存 **-55%** | 借用式 `YamlMapCursor` 单遍直构强类型 `ProxySpec`（零 `HashMap`、零 `#[serde(flatten)]` 缓冲）；差分继承 `EngineRuntime`；WS 分桶单采样广播 |

## 2. 目标架构拓扑与模块分层

重构后工作区由 20 个生产模块收敛为 **18 个职责正交的生产 Crate**（退役 `meow-lwip` 与 `meow-anytls`，不拆分额外生产微包以保持 `crates.io` 发布拓扑稳定）及 **1 个开发期专用 `meow-testkit`（`publish = false`）**，严格保持 `ADR-0001` 依赖单向无环与叶子层隔离：

```mermaid
flowchart TD
    App["meow-app / meow-cli / meow-bench"] --> Api["meow-api (REST + Bucketed WS Fan-out + Origin/Bearer Guard)"]
    App --> Config["meow-config (Zero-Map YamlMapCursor + ParseSource Security Gates)"]
    Api --> Runtime["EngineRuntime (Owned Mutation + Diff-Inherited Sockets + 3-Step DNS Fence)"]
    Config --> Runtime
    Runtime --> Listener["meow-listener (InboundTcpAcceptor + 7-in-1 InboundUdpDemux + RFC9112 HttpProxy)"]
    Runtime --> Tunnel["meow-tunnel (Single Relay FSM + Hot/Cold Slab + Batch UDP NAT)"]
    Runtime --> Dns["meow-dns (SIEVE 40B Cache + Stack Wire Synthesis + Per-Owner HTTPS Cache)"]
    Listener --> Http["meow-http + meow-module + meow-quickjs (Precompiled Bytecode + Isolated Runtime)"]
    Listener --> Tunnel
    Listener --> WgStack["meow-wgstack (Unified smoltcp L3 Stack: TUN + WG + Tailscale)"]
    Tunnel --> Rules["meow-rules (4-Pass Optimizer + 16B RuleInstr VM)"]
    Rules --> Trie["meow-trie (8B DomainTrie + Flat KeywordTrie)"]
    Tunnel --> Proxy["meow-proxy (Unified Outbounds + AtomicSnap Groups + DatagramMux)"]
    Tunnel --> Dns
    Proxy --> WgStack
    Proxy --> Transport["meow-transport (Strict Leaf Crate: BoringSSL Crypto/TLS, TLS-Record, Zero-Copy WS, H2/XHTTP, Stream-Only AnyTLS, Opt-in QuicCore)"]
    Dns --> Transport
    WgStack --> WireGuard["meow-wireguard (Direct BoringSSL Noise + Adaptive CryptoPool)"]
    WgStack --> Common["meow-common (Sole Protected Socket Chokepoint + IoStream + PacketIo + AtomicSnap + SQLite Ring)"]
    Listener --> Common
    Tunnel --> Common
    Proxy --> Common
    Rules --> Common
    Dns --> Common
```

## 3. 分模块深度诊断与目标设计规格

### 3.1 核心契约与出站套接字保护隘口（`meow-common`）：对象安全 `IoStream`、幂等 `PacketIo` 与唯一受保护 Socket 工厂

#### 现状病灶（精确源码定位）
1. **异步特征堆分配风暴**：`crates/meow-common/src/adapter.rs:170-362`（`ProxyAdapter`）、`adapter.rs:385-403`（`ProxySelection`）、`conn.rs:101-121`（`HttpsHandler`）与 `conn.rs:347-420`（`ProxyPacketConn`）全部标注 `#[async_trait]`。每次 `dial_tcp`、`dial_udp` 以及未实现 `PollPacketConn` 路径上的**每一个 UDP 数据报**（`read_packet` / `write_packet` / `controller_closed` `conn.rs:364`）均强制触发 `Box::pin` 堆分配。
2. **流特征碎片化与双重虚表**：`conn.rs:39-87, 233-345` 与 `meow-tunnel/src/tcp.rs:511-528` 维护 `ProxyConn`、`WriteBytes`、`ConnReadHalf`、`ConnWriteHalf`、`ClientStream`、`PollPacketConn` 六套重叠特征；`meow-tunnel/src/udp.rs:113-115` 的 `CountedPacketConn` 同时持有 `Arc<dyn ProxyPacketConn>` 与 `Option<Arc<dyn PollPacketConn>>`，产生双重引用计数与双重虚表跳转。
3. **持久化底座重复**：`logbook/store.rs`（`432` 行）与 `traffic_ledger/store.rs`（`747` 行）各自独立维护后台写线程、队列生命周期与 SQLite 事务刷新样板。

#### 目标设计规格
1. **单一对象安全流契约 `IoStream`（100% 保留 `OpenObservation`、跨线程缓冲回收池与嵌入方兼容）**：
   - `into_split` 采用先验 `can_split(&self) -> bool` + `into_split(self: Box<Self>) -> Option<SplitIoStream>` 契约（避免返回类型包含 `Self` 触发 `rustc E0038`），完整保留 `open_observation`（代理组延迟确认可达性 `conn.rs:234`）以及 `take_write_buf` / `recycles_write_bufs`（支撑 `SsFastStream` 与 `AnyTLS` `64 KiB` 跨线程写块归还池），并对 Unix 裸 FD 探测做 `#[cfg(unix)]` 平台门控：
   ```rust
   pub struct SplitIoStream {
       pub read: Box<dyn IoReadHalf>,
       pub write: Box<dyn IoWriteHalf>,
   }

   pub trait IoWriteHalf: AsyncWrite + Unpin + Send {
       #[cfg(unix)]
       fn raw_fd(&self) -> Option<std::os::fd::BorrowedFd<'_>> { None }
       fn write_headroom(&self) -> usize { 0 }
       fn preferred_bulk_size(&self) -> Option<usize> { None }
       fn take_write_buf(&mut self, _min_cap: usize) -> Option<BytesMut> { None }
       fn recycles_write_bufs(&self) -> bool { false }
       fn poll_write_buf(
           &mut self,
           cx: &mut Context<'_>,
           buf: &mut Option<BytesMut>,
       ) -> Poll<io::Result<()>>;
   }

   pub trait IoReadHalf: AsyncRead + Unpin + Send {
       #[cfg(unix)]
       fn raw_fd(&self) -> Option<std::os::fd::BorrowedFd<'_>> { None }
   }

   pub trait IoStream: IoReadHalf + IoWriteHalf + Sync {
       fn open_observation(&self) -> Option<&OpenObservation> { None }
       fn remote_destination(&self) -> String { String::new() }
       fn can_split(&self) -> bool { false }
       fn into_split(self: Box<Self>) -> Option<SplitIoStream> { None }
   }
   ```
2. **单一幂等批量包契约 `PacketIo`（彻底废除 `ProxyPacketConn` / `PollPacketConn` 双轨制，严格守护重试幂等性与回包归因契约）**：
   - **重试幂等帧偏移不变量**：`PacketBuf` 显式区分不可变的载荷起始偏移 `payload_off: u16`（初始化为 `required_headroom()`）与当前线格式起始偏移 `wire_off: u16`。适配器仅当 `wire_off == payload_off` 时在 `payload_off - hdr_len .. payload_off` 原地写入一次协议头并更新 `wire_off = payload_off - hdr_len`；若底层套接字返回 `Poll::Pending` 或部分发送 `0 < k < pkts.len()`，下次重轮询 `&mut pkts[k..]` 直接写出 `&buf[wire_off..]`，**从机制上杜绝 `Pending`/部分写出重试时的双重写头与载荷踩踏**。
   - **完整保留入站域名回包归因钩子**：保留 `local_udp_destination` 与 `udp_target_is_delegated`（`conn.rs:406-419`），确保服务端入站（`VLESS XUDP` / `AnyTLS UoT` / `SOCKS5`）在 `DIRECT` 出站经 `dns.direct-nameserver` 二次解析直连不同 IP 时，仍能诚实校验真实回包源地址，绝不发生虚假域名覆写：
   ```rust
   pub struct PacketBuf {
       pub buf: BytesMut,
       pub payload_off: u16, // 原始 UDP 载荷固定起始于 `buf[payload_off as usize..]`
       pub wire_off: u16,    // 首次封装协议头后前移至 `payload_off - hdr_len`，重轮询幂等
       pub addr: SocketAddr,
   }

   pub trait PacketIo: Send + Sync {
       fn required_headroom(&self) -> u16 { 0 }
       fn poll_recv_batch(
           &self,
           cx: &mut Context<'_>,
           out: &mut [PacketBuf],
       ) -> Poll<io::Result<usize>>;
       fn poll_send_batch(
           &self,
           cx: &mut Context<'_>,
           pkts: &mut [PacketBuf],
       ) -> Poll<io::Result<usize>>;
       fn poll_closed(&self, _cx: &mut Context<'_>) -> Poll<()> { Poll::Pending }
       fn poll_writes_quiesced(&self, _cx: &mut Context<'_>) -> Poll<()> { Poll::Ready(()) }
       fn local_addr(&self) -> Result<SocketAddr>;
       fn close(&self) -> Result<()>;
       fn local_udp_destination(&self, _requested: SocketAddr) -> Option<SocketAddr> { None }
       fn udp_target_is_delegated(&self) -> bool { false }
   }
   ```
3. **唯一出站套接字保护隘口扩展 GSO/GRO（严守 `crate_invariants_test` F5 `#695`，防 Android VPN 泄漏与 TUN 死循环）**：
   - **安全铁律**：全仓任何模块（含新增的 `meow-wgstack::BatchUdpSocket` 与 QUIC 出站传输层）**绝对禁止**在 `crates/meow-common/src/socket_protect.rs` 之外直接调用 `socket2::Socket::new`、`std::net::UdpSocket::bind`、`tokio::net::UdpSocket::bind` 或 `libc::socket` 创建出站套接字！
   - GSO/GRO 批量 UDP 套接字配置必须在 `meow_common::{bind_udp_for_peer, bind_udp_with_opts}` 内部完成：先顺序执行 **Android/iOS `socket_protector`（`VpnService.protect(fd)`）、`SocketFactory`、Linux `SO_MARK` / `SO_BINDTODEVICE`、macOS `IP_BOUND_IF` / Windows 接口绑定**，确认出站保护无误后，再在同一受保护 FD 上探测开启 `UDP_GRO` / `UDP_SEGMENT` 与缓冲区扩容。同时 100% 保持外部嵌入方公共接口（`SocketFactory`、`set_socket_protector`、`BoundDnsServer::from_socket`）签名兼容。
4. **内置零依赖原子快照槽 `AtomicSnap<T>` 与共享 `sqlite_ring.rs`**：
   - 遵循 `ADR-0009`（不重新引入外部 `arc-swap`），在 `meow-common` 内提供 `~60` 行 `AtomicSnap<T>`；合并 `logbook`（`ADR-0014`）与 `traffic_ledger`（`ADR-0015`）后台批处理 SQLite 写队列为 `sqlite_ring.rs`，保留 `minimal` 特性下 `disabled.rs` 空桩与 iOS/tvOS 系统库链接策略。

### 3.2 隧道数据面与统计引擎（`meow-tunnel`）：单一转发状态机、64 位无碰撞连接 ID 与跨重载驻留流量表

#### 现状病灶（精确源码定位）
1. **`relay.rs` 12 套重复转发路径（`1,989` 生产行 + `2,214` 测试行）**：`HalfCopy`（`relay.rs:253`）至 `relay`（`:1642`）在 12 个分支重复实现半关闭排空（30s linger）、空闲超时与字节计数。
2. **`Statistics` 建连/断连高并发竞争（`statistics.rs:477-522`）**：同时维护 **6 个并发容器**（`connections: DashMap<Uuid, ConnectionInfo>` `:489`、`headless_connections` `:495`、`proxy_traffic` `:505`、`udp_flows` `:508`、`udp_nat` `:511`、`ledger_names` `:515`）及 `RuleMatchCounters: DashMap`（`:40-42`）。每条短连接建立均执行 `Uuid::new_v4()`、`chrono_now()` RFC3339 字符串格式化（`:1146`）与多次哈希分片加锁。
3. **UDP 每包时钟系统调用（`udp.rs:71-75`）**：`monotonic_ms()` 在每次 `UdpSession::touch()` 时调用 `Instant::now()`，200k PPS 下每秒触发 20 万次系统时钟读取。

#### 目标设计规格
1. **单一两阶段可组合转发器（`relay.rs` 压降至 `<= 680` 行）+ `MemoryReclaimer` 联动的线程局部块池**：
   - 统一入口 `relay_streams(a: Box<dyn IoStream>, b: Box<dyn IoStream>, opts: RelayOpts)`：
     - **Phase 1（`< 32 KiB` 短流快速通道）**：复用调用栈帧内缓冲，**0 次堆分配、0 次 `tokio::spawn`**（严格守护 `ADR-0008` `alloc_count_test`）。
     - **Phase 2（`>= 32 KiB` 大流升级）**：检查 `can_split()` 后调用 `IoStream::into_split()`：
       - 若在 Linux/Android 上双端 `raw_fd().is_some()`：直入双工零拷贝 `splice(2)` 管道。
       - 否则优先调用下游 `IoWriteHalf::take_write_buf()` 复用跨线程回收块；若无回收池则向工作线程局部缓冲池 `tls_slab_pool`（每工作线程上限 `4 × 64 KiB`）借用，通过 `poll_write_buf` 零拷贝推进双任务并发读写。
     - **休眠工作线程防驻留契约（守护 `#1156`/`#1171`）**：`tls_slab_pool` 必须直接注册进 `meow_app::memory_reclaim::MemoryReclaimer` 的 `on_worker` 钩子（`memory_reclaim.rs:155`），在每次 15s 静默期 epoch 唤醒会合时将所有休眠工作线程的 `thread_local!` 缓存块确定性清空至 `0 B` 后再触发 `mi_collect(true)`。
2. **冷热分离 16 分片 `Slab` 连接追踪器（`statistics.rs` 压降至 `<= 560` 行，完整消除 LIFO UUID 撞号与重载流量丢失）**：
   - **32 位跨平台原子规范**：所有字节计数器与单调时钟一律使用 `meow_common::atomic::{AtomicI, AtomicU}`（在 MIPS32 等无 64 位原子目标上自动降级为 32 位原子并在截断域做 `wrapping_sub` 比较，`atomic.rs:13-25`，严禁裸用 `AtomicU64`）。
   - **单缓存行热槽 `ConnSlotHot`（64 位目标实测 `<= 64 B`，较当前 `120 B` `ConnectionInfo` 缩减 `>= 46%`）+ 按需惰性唤醒器**：
     - 热路径流量收发仅更新 `ConnSlotHot` 中的 `upload: AtomicI` 与 `download: AtomicI`；关闭唤醒器改为惰性指针槽 `LazyWakerSlot`（正常生命周期 `0` 堆分配），并内联 `#[cfg(feature = "traffic-ledger")]` 的 `settled_up: AtomicI` / `settled_down: AtomicI` / `ledger_epoch: AtomicU32` 结算游标。
     - `flags: AtomicU8` 内置 `ACTIVE | UDP | CLOSING | INTERNAL_DNS` 位，使 headless 模式在 `metadata` 置空时仍能通过 `INTERNAL_DNS` 位精确执行 `close_connections_counted_where`（守护 `#974`：路由表热重载时不断开 `type: dns` 内部流）。
   - **同下标冷元数据槽 `ConnSlotCold` 与 64 位零碰撞 RFC 4122 UUIDv4 派生（面板与 REST API 100% 兼容）**：
     - 鉴于 `Slab` 空闲槽采用 **LIFO** 复用（短连接场景下 `slot 0` 每秒可复用上万次，`16-bit` 代际号 3 秒即回绕撞号），`ConnSlotCold` 存储每分片单调递增的 **64 位序号 `conn_seq: u64`**（分片写锁内自增，兼容 MIPS32 无需 64 位原子指令）。
     - API 序列化与 `GET|DELETE /connections/{id}`（`routes.rs:965-985`）双向可逆映射：将 `(boot_nonce ^ conn_seq, shard: u8, slot: u32)` 编码为 128-bit `uuid::Uuid` 并显式置位 **RFC 4122 Version 4 (`0x4000`) 与 Variant 1 (`0x8000`) 标志位**——既确保 `2^60` 连接周期内 **0 碰撞**（绝不与 `recently_closed` `256` 槽环或前端面板增量 diff 冲突），又 100% 通过 `Uuid::parse_str` 与各类 Clash 面板的严格 UUIDv4 正则校验，且建连热路径 **0 次 CSPRNG 系统调用、0 次字符串分配**。
     - 完整保留 `Arc<Metadata>`、`chains: SmallVec<[Arc<str>; 1]>`、`rule: RuleType`、`rule_payload: SmolStr`、`ConnNotes`、`LedgerKey`（含 `OnceLock<SmolStr>` 进程名回填）以及断连时的 `ADR-0015` `traffic_ledger` 差额结算。
   - **跨重载永久驻留的 `ProxyIdRegistry`（守护 `GET /statistics` 历史契约）**：
     - 遵循 `statistics.rs:505` 与 `routes.rs:1344`（*“a proxy stays listed after a reload removes it”*），`Statistics` 维护跨重载只增不删的代理名驻留表 `ProxyIdRegistry`（`proxy_name -> u16` ID + `AtomicSnap<Arc<[Arc<ProxyTraffic>]>>`）：活跃流在热路径仍以 `u16` `proxy_id` 做 `O(1)` 数组寻址更新原子字节数，而热重载移除的代理节点永久保留其历史累计上下行流量，绝不丢失账目；`RuleMatchCounters` 改为 `[AtomicU; RULE_TYPE_COUNT]` 定长数组。
3. **100ms 粗粒度原子时钟与批量 UDP NAT（`udp.rs` 压降至 `<= 420` 行）**：
   - 全局后台心跳每 `100 ms` 更新单个 `COARSE_MONO_MS: AtomicU`（`Relaxed` 读取 `< 1 ns` + `wrapping_sub` 空闲判定）。
   - 批量 `PacketBatch`（单次 `poll_recv_batch` 取 `32` 包 -> 同流连续包合并一次 NAT 查找与一次 `fetch_add` -> 单次 `poll_send_batch` 发出）。

### 3.3 规则编译与匹配引擎（`meow-rules` + `meow-trie`）：吸收 4 遍优化器，一步编译至 `16 B` 字节码

#### 现状病灶（精确源码定位）
1. **跨包双重表达（净冗余 ~`4,100` 行）**：`meow-rules/src/parser.rs:8-37` 先将规则解析为 ~25 种 `Box<dyn Rule>` 堆对象；随后 `meow-tunnel/src/rule_ir.rs`（`2,336` 生产行 + `3,625` 测试行）再反向拆解降级为 `40 B` `CompiledSlot` 并维护第二套匹配实现。
2. **关键字线性扫描与运行期切分热点**：`rule_ir.rs:582-645` 虽已建立 `DomainIndex` 最小下标前缀上界 `0..scan_end`，但多条 `DOMAIN-KEYWORD` 仍不在前缀索引内，需逐槽做子串扫描；且 `RematchName` 在 `rule_ir.rs:1946` 每次命中动态执行 `split('/')`。

#### 目标设计规格
1. **将 `rule_ir.rs` 的 4 遍编译期优化器直接下沉至 `meow-rules` 并彻底删除 `crates/meow-tunnel/src/rule_ir.rs`（`-5,961` 行）**：
   - 解析器从规则文本一步生成扁平 `16 B` `RuleInstr` 字节码与分类常量池（彻底废除 ~25 个 `Box<dyn Rule>` 中间结构体，同时 **100% 继承现有 4 遍编译期裁剪**：仅在 `MATCH,DIRECT` 后裁剪死规则 `#513`、同策略去重、同策略 `ShadowOracle` 遮蔽消除、以及同策略同需求位 `CidrCoverage` 合并；并保留 `GET /rules`、`PATCH /rules/disable` 按 `(rule_type, payload, target)` 跨重载跟随开关语义 `routes.rs:850`）：
   ```rust
   #[repr(C)]
   #[derive(Clone, Copy)]
   pub struct RuleInstr {           // 16 B 定长指令（较当前 40 B CompiledSlot 缩小 60%，L1 缓存密度提升 2.5x）
       pub opcode: u8,              // 字节码操作码（含预分派标记）
       pub flags: u8,               // SRC | NEGATE | DEMANDS_IP | DEMANDS_PROC | NO_RESOLVE | EVAL_HOST_IDX
       pub target_id: u16,          // 驻留策略名表索引（或预解析的 SubRuleBlockId）
       pub operand: u32,            // 分类常量池下标（IpRangeSet / PortSet / SwappableRuleSet / Regex）
       pub rule_index: u32,         // 原始规则序号（供 REST API 与 ADR-0014 Logbook 按序号记账）
       pub payload_off: u32,        // 紧凑 StringArena 偏移（命中时零分配切片借用）
   }
   ```
2. **`HostPreIndex` 联合最小下标前缀上界裁剪（`DomainTrie` + 内置扁平 `KeywordTrie`）**：
   - 在 `meow-trie` 内新增 `~140` 行零外部依赖的密封扁平双数组关键字自动机 `KeywordTrie<u32>`（不引入重型外部 `aho-corasick` Crate，严守 `ADR-0007` `minimal` 预算）。
   - 编译期将所有可索引的 `DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-WILDCARD` 封入 `DomainTrie<u32>`（保留 `ascii_only` 守卫，对 `bücher.example` 等非 ASCII 规则自动保留字节码回退求值），并将全部 ASCII `DOMAIN-KEYWORD` 封入单个 `KeywordTrie<u32>`。
   - 匹配期仅需一次 `DomainTrie` 查找 + 一次单遍 `KeywordTrie` 扫描即得出联合最早域名命中位置 `scan_end = min(trie_hit, kw_hit)`：主循环仅需扫描 `0..scan_end` 区间内更早的非域名规则（并实时遵守 `RuleStats::disabled` 位掩码跳过已通过 REST API 禁用的规则槽），同时将区间内所有 `EVAL_HOST_IDX == false` 的域名与关键字指令 `O(1)` 跳过。
3. **热更新与状态契约零退化**：
   - **`RuleProvider::refresh()` 热刷新（`#553` & `#625`）**：`RULE-SET` 指令通过 `operand` 指向常量池中的 `Arc<RwLock<CompiledSet>>` 间接句柄（携带 `SRC` 标志位切换源/目的 IP 与端口轴 `#625`），远程规则集后台刷新无需重编译主字节码即原子生效。
   - **`TargetCheck` 与 `Rematch` 零分配跳转（`#513`, `#533`, `#969`, `#974`）**：`SUB-RULE` 与代理组 `Rematch` 路径在编译期预切分为 `u16` `SubRuleBlockId`，完整支持 `Usable | Rematch(block_id) | Unusable | Pass | Missing` 状态转换、深度环检测、`StagedSubRule` 按需 IP/进程回填及跨 `match_rules_lazy -> match_rules` 的单次告警去重缓冲。

### 3.4 DNS 解析与缓存子系统（`meow-dns`）：SIEVE 读锁 `40 B` 缓存、栈上零分配合成与逐 Owner 防漏 `HTTPS` 缓存

#### 现状病灶（精确源码定位）
1. **缓存命中写锁串行化与结构体膨胀**：`crates/meow-dns/src/cache.rs:65-76, 273-288` 使用 16 分片 `Mutex<LruCache<Arc<str>, CacheEntry>>`。每次缓存**命中**也必须获取排他 `Mutex` 更新双向链表；且 `CacheEntry`（`72 B`）与 `ReverseEntry` 内含 `16 B` `Instant`。
2. **`DnsServer::try_answer_local` 热路径隐式堆分配**：`crates/meow-dns/src/server.rs:463-647` 中 `parse_question`（`:871`）在**每次查询**时分配堆 `String`，`build_response` / `build_nxdomain` / `build_noerror_empty`（`:933, 976, 1072`）在**每次本地命中**时分配 `Vec::with_capacity(512)`。
3. **`HTTPS` / `SVCB`（`QTYPE=65`）100% 穿透无缓存**：现代浏览器与 macOS/iOS 每次建连并发查询 `A`、`AAAA` 与 `HTTPS`（Type 65）；当前 `try_answer_local`（`server.rs:514`）对 `qtype == 65` 一律返回 `LocalAnswer::Upstream`，消耗 `MAX_IN_FLIGHT` 许可、`tokio::spawn` 任务并等待上游 RTT。
4. **第五套 `quiche` 驱动重复**：`crates/meow-dns/src/quic.rs`（`1,350` 生产行）独立维护 DoQ / DoH3 `quiche` 状态机。

#### 目标设计规格
1. **`RwLock<ClockCache>`（SIEVE 无写锁命中）+ `40 B` `CacheEntry`（守护双栈独立合并与 `600s` 嗅探反查表）**：
   - 缓存存储规范化结构数据：`ips: Box<[IpAddr]>`（16 B）、相对启动单调秒 `expire_v4: u32`（4 B）与 `expire_v6: u32`（4 B）、驻留上游标签 ID `source_id: u16`（2 B）、`neg_v4: u8` / `neg_v6: u8`（各 1 B，精确区分 `None | NoData | NxDomain`）及 SIEVE `visited: AtomicU8`（1 B），使 **`CacheEntry` 由 `72 B` 降至 `40 B`（`-44.4%`，大幅优于 `ADR-0011` 预算）**；同时将 `ReverseEntry` 的 `Instant` 替换为 `u32` 单调秒，100% 保留 `merge_family` 写入 `600 s` `REVERSE_TTL_FLOOR` 嗅探反查表契约（`cache.rs:256, 597`）。
   - 缓存命中仅持分片 `RwLock::read()` 并以 `Relaxed` 置位 `visited`（**0 写锁竞争**）；仅在未命中插入时持写锁做单指针 SIEVE 淘汰。
2. **`DnsServer` 全栈零堆分配本地快路径（`try_answer_local_into` + `[u8; 1232]` 栈缓冲）**：
   - `parse_question_stack` 直接在 `[u8; 256]` 栈缓冲上拼接原始线格式标签（保持 `ADR-0013` `record_owner_text` 不做 IDNA 解码的 `xn--` 原始键语义，`server.rs:1400`），全程借用 `&str` 查表，**0 次 `String` 分配**。
   - 命中 `hosts:`、`FakeIP`、`ClockCache` 或 `ipv6: false` 短路时，直接在调用方传入的 `[u8; 1232]` 栈切片内生成响应：
     - **100% 守护 DNS 0x20 大小写混淆防伪**：逐字节原样回显当前客户端请求中的 `&query[12..12 + question_len]`（绝不复用历史查询者的大小写），答案区采用 `0xC00C` 压缩指针 + 剩余存活秒数 `TTL` + `4 B`/`16 B` 地址。
     - **精确 EDNS0 与 `dns.nftset` 契约**：当请求 `ARCOUNT > 0` 时解析客户端宣告的 EDNS0 UDP 载荷上限（`version > 0` 返回 `BADVERS`）并回显最小 `OPT` 记录，超限时按 RFC 6891 置 `TC=1`；无 `dns.nftset` 钩子时直接从栈切片调用非阻塞 `try_send` 发出（**单次命中 0 次堆分配**），有 `PendingHook` 时仅在入阻塞池前做一次切片拷贝以确保 netlink 注入严格先于回包发出。
3. **逐记录 Owner 动态判定的 `HTTPS` / `SVCB`（`QTYPE=65`）防漏缓存（严堵 CNAME / 附加区 FakeIP 真实源站 IP 泄露，`ADR-0013`）**：
   - **关键安全约束**：绝不允许仅按查询名 `qname` 预烘焙静态整包响应！当 `qname` 命中 `fake-ip-filter`（免 FakeIP）但通过 `CNAME` 跳转至一个受 FakeIP 保护的目标域名，或 `authorities`/`additionals` 混合携带受 FakeIP 保护的胶水记录，或运行期 `SystemHosts` 动态变更时，按 `qname` 放行会把目标站点的真实 `ipv4hint`/`ipv6hint` IP 泄露给浏览器 HTTP/3 栈，导致流量直连逃逸（`server.rs:699-725, 1805-1875, 1954-1962`）。
   - **零重解析逐 Owner 动态合成机制**：`512` 槽 `HttpsCacheEntry` 以紧凑结构保存 `answers`/`authorities`/`additionals` 中**每一条 RR 的原始线格式标签 `owner`（`xn--` 语义）**、原始 RDATA 切片及预剥离 `ipv4hint`/`ipv6hint`（含同步清理 `mandatory` 列表 `server.rs:1337-1384`）变体切片。**每次缓存命中时，在当前活跃代际 `Resolver` 上对每条 RR 独立求值 `resolver.fake_ip_active_for(&rr.owner)` 与 `!resolver.ipv6_enabled()`**，选取该 RR 对应的安全 RDATA 切片在 `[u8; 1232]` 栈缓冲上即时编码响应（若 `qname` 自身当前已变为 `hosts:` 静态映射或 FakeIP 拦截规则变化，优先走对应分支）——**0 次 `hickory-proto` 重解析，且在 CNAME 跨区与 `SystemHosts` 动态热更新下 100% 零源站 IP 泄露**。`POST /cache/dns/flush` 同步清空该表。
4. **DoQ / DoH3 迁移至 `meow_transport::quic::QuicCore`**：`meow-dns/src/quic.rs` 由 `1,350` 行缩减至 `~350` 行纯 RFC 9250 DoQ 流封装。

### 3.5 传输层、密码学收敛与无监听符号 AnyTLS 内聚（`meow-transport`，退役 `meow-anytls`）

#### 现状病灶（精确源码定位）
1. **密码学双轨与双版本 `aes-gcm`**：`crates/meow-transport/Cargo.toml:130, 151, 182-183` 同时直接依赖 `aes-gcm 0.10` 与 `aes-gcm11 (0.11)`、`chacha20poly1305`、`x25519-dalek`、`aes 0.8/0.9`、`cipher 0.5`、`pbkdf2`、`des`；`reality_tls.rs:2467`、`restls/tls13.rs:1184`、`kcptun/crypt.rs:212` 与 `meow-wireguard/src/crypto.rs:14-296` 在 `opt-level = "z"` 下运行纯 Rust 标量密码学，吞吐仅为 BoringSSL 汇编的 `1/6`–`1/4`。
2. **五套 TLS 伪装协议重复手写握手与记录层（`~14,800` 生产行）**：`build_client_hello` 重复 4 次，`parse_server_hello` 重复 3 次，`read_record` 重复 2 次。
3. **WebSocket 与 BoringSSL 流冗余拷贝**：`ws.rs:914, 942-955`（`2,041` 生产行）每帧 `Bytes::copy_from_slice` 并双重调用 `poll_write_side_flush`；`tls/boring_stream.rs:104-111` 每次排空后将 `read_buf`/`write_buf` 置回空 `Vec::new()` 触发下一记录重分配。
4. **`meow-anytls` 巨型内嵌分支（`27,862` 总行）**：`session/session.rs` 单文件 `11,538` 行，含未使用的 `rustls` `server/`（`1,460` 行）。

#### 目标设计规格
1. **统一 BoringSSL 原语门面（`crates/meow-transport/src/crypto.rs`）与安全接口优先 + 分阶段零死代码原则**：
   - **安全 `boring 5.2` 接口优先原则**：凡 `boring 5.2` 已提供安全 `Send + Sync` 封装的原语，严禁手写 `boring_sys` `unsafe` FFI 包装！
     - **第一级（M3.1 PR #1329 已落地：`235` 行生产 + `222` 行单测）**：
       - `meow-wireguard/src/crypto.rs`（`214` 行生产 + `231` 行单测）：直接采用安全 `boring::aead::{AeadCtx, Algorithm}`（含 `Algorithm::chacha20_poly1305()` 与 `Algorithm::xchacha20_poly1305()`），**全文件 `0` 处 `unsafe`** 并从 `meow-wireguard/Cargo.toml` 移除直接 `boring-sys`、`chacha20poly1305` 与 `aead` 依赖（保留 `wireguard-boring = []` 兼容别名）。
       - `meow-transport/src/crypto.rs`：`AeadKey`（`aes_128_gcm`、`aes_256_gcm`、`chacha20_poly1305`、`xchacha20_poly1305`）与 `md5` / `sha256` 全部直接调用安全 `boring::aead::AeadCtx` 与 `boring::hash::hash`（解密校验失败时经 `boring::error::ErrorStack::get()` 自动清空线程局部错误栈）；仅在 `boring 5.2` 尚未暴露安全封装的原语上最小化使用 `boring_sys`：`x25519_public_from_private` / `x25519_dh`（含常量时间全零低阶点拒绝）、`pbkdf2_hmac_sha1`（含空口令非悬空指针保护）以及 `kcptun` 所需的单块 `AesEcb` 与 `TdesEde3`（析构均经 `zeroize` 擦除）。工作区生产路径彻底移除 `aes-gcm`、`aes-gcm11`、`aes`、`pbkdf2`、`des`、`chacha20poly1305` 与 `x25519-dalek`。
       - **KCP 密码表零破坏兼容**：BoringSSL 未内置的 `salsa20`、`blowfish`、`cast5`、`twofish`（连同仓内手写的 `tea`/`xtea`/`xor`/`null`/`none`、显式拒绝 `sm4` 与未知名称回退 `aes-256-cfb`，`kcptun/crypt.rs`）**严格保留在可选 `kcptun` 特性门控下**——对 `minimal` 二进制体积开销为 **`0 B`**，同时 `default`/`full` 保持对上游 `kcp-go` 全量 14 种 `crypt` 配置与 `kcptun_e2e` 的 **100% 兼容**。
     - **第二级（M3.4 `Shadowsocks` / `VMess` 仓内收敛时按需同 PR 增补，严禁提前落地死代码）**：`hmac_sha1/256/384`、`hkdf_sha1`、`md5_evp_bytes_to_key` 与对称流密码（`aes_cfb128`、`aes_ctr`、`aes_cbc`、`chacha20_ietf`、`rc4`）仅在 M3.4 移除外部 `shadowsocks` Crate 产生真实调用方时迁入，实现生产树 **0 套 RustCrypto AEAD 副本**与 **0 行无调用方原语**。
2. **共享 TLS 记录与握手解析器（`tls_record.rs`）**：M3.1 先行抽离 `85` 行记录头帧辅助函数（`TLS_RECORD_HEADER_LEN`、`parse_record_header`、`write_record_header`）；后续阶段继续收敛 `ParsedHello<'a>` 与 `ClientHelloBuilder`（保留 `zeroize` 对握手私钥/共享秘密的确定性擦除），使 `reality`、`reality_server`、`shadow_tls`、`restls`、`jls` 与 `simple_obfs` 持续去重。
3. **零拷贝且 100% 守护异步唤醒与 Early-Data 契约的 RFC 6455 WebSocket 编解码器（M3.4 移除 `tokio-tungstenite`，`ws.rs` 压降至 `~850` 行）**：
   - 暴露 `IoWriteHalf::write_headroom() = 14`，在 `BytesMut` 前部原地写入 `2..14 B` WS 帧头并按 64 位字对齐原地掩码异或，单次写出、零 `copy_from_slice`、零双重 flush。
   - **四项强制兼容与防死锁不变量（严禁简化丢失）**：
     1. **`max-early-data`（`<= 2048 B`）延迟握手与双半部广播唤醒（`ws.rs:85-108, 312-460`）**：将首包按 base64url 编码注入 `Sec-WebSocket-Protocol`（或自定义 `early-data-header-name`），仅当缓冲填满、`max_early_data == 0` 或调用方主动 `flush`/`read` 时才启动 HTTP Upgrade；若流在延迟握手完成前已 `into_split`，`UpgradeShared` 必须同时唤醒挂起的读/写双 Waker（`upgrade_completion_wakes_every_parked_half`），并通过 `CompletionGuard` 保证运行时提前析构时不悬垂。
     2. **读侧代驱写尾排空（`drive_flush_from_read` + `FanoutWake`，`ws.rs:530-590`）**：当上层（如 SS-over-WS）写入握手包在底层背压下 `Pending` 后仅轮询 `poll_read` 等待回包时，`poll_read` 必须使用 `FanoutWake` 代驱未刷完的写尾且绝不制造空转自唤醒风暴（`ws_lower_layer_split_drain_manufactures_no_wakeups`）。
     3. **写错误延迟浮出（`pending_read_flush_error`，`ws.rs:620-690`）**：`poll_read` 代驱写尾遇到的传输错误必须暂存，待缓冲区中已收到的入站帧全部交付给上层后再返回错误，绝不吞没服务端临终响应。
     4. **原始 OS `errno` 透传（`#680`）与 `poll_shutdown` Close 帧**：完整保留 `io::Error::raw_os_error()` 供 `DialFailureTracker` 精确识别本机 `EMFILE`/`ENOBUFS` 资源耗尽（避免误判远端代理节点死亡），并在 `poll_shutdown` 时规范发送 RFC 6455 Close 控制帧。
   - `tls/boring_stream.rs` 保持 `<= 32 KiB` 常驻容量 `clear()` 复用，并接入 `MemoryReclaimer` 空闲收缩。
4. **整包退役 `meow-anytls`（`27,862` 行），以无套接字纯流层 `meow_transport::anytls`（实测 `4,266` 生产行 + `1,242` 单测行 = `5,508` 行，缩减 `80.2%`）替代**：
   - **静态门禁合规铁律（F1/F2/F5 零豁免）**：`meow-transport/src/anytls/` 零原始 Socket、零 `\baccept\b`/`\bbind\b`/`\blisten\b`/`\bServer\b`/`\bAcceptor\b`/`\bTcpListener\b` 符号（`ServerSettings` 为合法单一标识符且对端错误文本统一为 `"remote error: ..."`），所有端口监听与 TLS 终结全部留在 `meow-listener/src/anytls.rs`，客户端拨号一律通过外部注入的 `TransportDialer` + `TlsConnect` 钩子经由 `meow_common` 受保护 Socket 隘口执行。
   - **五子模块真实类型与并发不变量架构（M3.1 PR #1329 已验证落地，含 `33` 项单元回归测试）**：
     - `mod.rs`（`286` 生产 / `58` 单测）：`Command`、`Frame`、`StringMap`、`AnyTlsError`、`TlsConnect`、`TransportDialer`、`send_authentication`（单次粘包认证写出）与 `verify_authentication_stream`（常量时间 SHA-256 校验 + 认证失败完整排空 `padding0` 防时序/探测侧信道）。
     - `padding.rs`（`198` 生产 / `42` 单测）：`PaddingFactory`、`SharedPaddingFactory`、`CHECK_MARK`。
     - `uot.rs`（`301` 生产 / `32` 单测）：`UotAddr`、`RequestHeader`、`read_uot_datagram`、`encode_uot_datagram`（`UoT v1` / `v2`）。
     - `session.rs`（`2,193` 生产 / `644` 单测，`14` 项单测）：`Session`（`new_client` / `new_server` / `new_inbound_with_spawner`）、`Stream`、`StreamIo`、`StreamReadGuard`、`StreamReadHalf`、`StreamWriteHalf`。严格守护：① 单一 `out_tx` FIFO 保证 `Fin` 排在已入队 `Push` 之后；② `Weak<Stream>` 指针代际校验防 `stream_id` 快速复用误关新流（`NEW-03`）；③ 非阻塞 `try_acquire_owned()` / `try_send()` 入站准入 + `MAX_STREAMS_PER_SESSION = 128` 上限（超限回 `Fin` 拒绝，绝不阻塞 `recv_loop`）+ `Settings` 顺序违例先刷出 `Alert` 再关会话；④ 三重接收信号量背压（单流 `256 KiB`、`1024` 帧、会话 `4 MiB`）；⑤ 客户端 v2+ `stream_id >= 2` 的 `3s` `SynWatchdog`（`#625`）与 `close()` 自任务免 `abort` 保护；⑥ `64 KiB` 7 字节头部预留写块回收池与 MIPS32 兼容 `AtomicUsize`。
     - `pool.rs`（`1,288` 生产 / `466` 单测，`15` 项单测）：`Client`、`PooledStream`、`SessionPoolConfig`。严格守护独占租约借出归还（`checkout_id`）、LIFO 最新优先复用与 `min_idle_sessions` 最新保留淘汰（`MAX_IDLE_SESSIONS = 64` + checkout 即时过期清理）、`2 ms` `closing` 归还会合等待、`reset()` 代际栅栏、`set_pool_close_notify` 异步断连即时注销及非 Tokio 线程安全析构。

### 3.6 用户态网络栈大一统（`meow-wgstack`，无死角退役 `meow-lwip`）

#### 现状病灶（精确源码定位）
1. **两套完整 TCP/IP 栈并存且 Linux `tun.stack: system` 隐式耦合 `lwip`**：
   - `meow-listener/src/tun/` 依赖 `meow-lwip`（`63,479` 行 C/H + `bindgen`/`cc`），且 `tun/device.rs:166` 每包执行 `buf[..n].to_vec()`。
   - **关键隐式耦合（`tun/mod.rs:14-18, 667-717`）**：Linux `tun.stack: system` 内核栈模式将 **IP 分片包、带 IPv6 扩展头的包及 ICMP Echo** 旁路喂给后台挂载的 `lwip::NetStack` 实例。
2. **主机级 TUN 与单节点 WG 的兼容陷阱（校验和卸载、64 槽 SYN 洪峰 `RST`、Happy Eyeballs 回退卡死与 PMTUD）**：
   - 虚拟网卡（Linux `offload: true` `virtio_net_hdr`、macOS `utun`、Windows Wintun）入站报文常带部分校验和或零校验和。
   - `WireGuard` 入站固定的 `LISTEN_POOL_CAP = 64` 惰性监听池在 `iface.poll` **之后**才补槽，主机全局 TUN 突发 `> 64` 个并发 `SYN` 会触发虚假 `TCP RST`。
   - 用户态栈在入站 `SYN` 时即完成本地三次握手；若后续出站 `dial_tcp` 失败时向本地应用发 `FIN` 而非 `RST`，会导致浏览器 Happy Eyeballs（IPv6 -> IPv4）快速回退停滞！
3. **`meow-wgstack/src/endpoint.rs`（`2,837` 生产行）四重抽象膨胀**：单文件并存 `BatchEndpoint`、`Endpoint`、`ProxyEndpoint` 与 `BridgedEndpoint`。

#### 目标设计规格
1. **五项机制闭环后整包退役 `crates/meow-lwip`（`-3,970` 行 Rust，`-63,479` 行 C/H）**：
   - **① 解耦 `tun.stack: system` 旁路**：在 `tun/system.rs` 内置 `~45` 行无状态 ICMPv4/ICMPv6 Echo Reply 响应器；对分片包与 IPv6 扩展头报文，开启 `smoltcp` 有界分片重组（`proto-ipv4-fragmentation` + `proto-ipv6`）交由轻量级 `meow-wgstack` 旁路重组器处理，使 `system` 栈 100% 脱离 `lwip`。
   - **② 虚拟网卡校验和卸载适配**：`ChannelDevice` 按平台与 `offload` 模式显式配置 `ChecksumCapabilities`（入站跳过已由内核/虚拟网卡保证的 L4 校验，出站在非硬件卸载路径补齐校验和）。
   - **③ `SYN` 驱动的批内即时监听槽扩容（杜绝突发虚假 `TCP RST`）**：在每批入站 IP 包喂入 `iface.poll()` **之前**轻量统计新流 `TCP SYN` 数量，在 `max_connections` 与 `TcpBufBudget` 预算内即时预补齐 AnyIP 监听槽（`SparseSocketBuf` 空槽 `< 256 B`）。
   - **④ 出站拨号失败 `TCP RST` 快速传播与 PMTUD 反馈（守护 Happy Eyeballs 与大包兼容）**：`WgStream` 显式区分**正常半关闭 EOF（调用 `socket.close()` 发 `TCP FIN`）**与**出站 `dial_tcp` 失败 / 转发异常中止（调用 `socket.abort()` 向本机应用瞬发 `TCP RST`）**，确保本地浏览器 IPv6 拨号失败时毫秒级回退 IPv4；当收到 `DF=1` 且超出 TUN MTU 的数据报时，回发标准 ICMPv4 `Fragmentation Needed` / ICMPv6 `Packet Too Big`。
   - **⑤ 零拷贝 `64 KiB` 页分片池**：TUN 设备读取使用 `64 KiB` `BytesMut` 页池通过 `split_to` 零拷贝切分数据报，消灭 `device.rs:166` 每包 `to_vec()`。
2. **`PacketEndpoint` 单一批量收发特征（严格经由 `meow-common` 受保护 Socket 隘口创建）**：将 `endpoint.rs` 4 套端点折叠为 `BatchUdpSocket`（底层 Socket 一律由 `meow_common::bind_udp_for_peer` 创建并完成 `protect(fd)` / `OutboundBinding` 后启用 Linux `recvmmsg`/`sendmmsg` + `UDP_GRO`/`UDP_SEGMENT`、macOS `recvmsg_x`/`sendmsg_x`、Windows 批循环）与代理链式 `ChainedPacketEndpoint`，代码压降至 `~1,250` 行。

### 3.7 出站代理协议群、五合一 QUIC 引擎与全矩阵防重放 Shadowsocks（`meow-proxy`）

#### 现状病灶（精确源码定位）
1. **五套各自为政的 `quiche` 驱动 + 四套重复 TLS 配置器（共 `14,539` 生产行）**：`http3_client`、`hysteria2`、`tuic`、`masque` 与 `meow-dns/src/quic.rs` 全部采用**单包 `recv_from`/`send_to`**，0 处启用 GSO/GRO 或 `recvmmsg`/`sendmmsg`。
2. **出站快速路径覆盖缺口**：12 个适配器缺失同步轮询批量 UDP；9+ 个适配器缺失 `into_split` + `WriteBytes`。
3. **代理组选择读锁热点**：多层嵌套代理组每条新连接争抢 `parking_lot::RwLock::read()`。

#### 目标设计规格
1. **特性门控五合一 `QuicClientPool<H: QuicProtocolHook>`（核心位于 `meow-transport::quic`，严守 `ADR-0007` `minimal` 隔离、`ADR-0001` F2 与 `F5` Socket 隘口）**：
   - **编译门控与无 Socket 绑定铁律**：`meow-transport/Cargo.toml` 中 `quic = ["dep:quiche", "tls"]` **绝不进入 `default` 或 `meow-app/minimal`**；`QuicCore` 自身不包含任何 `bind`/`Server`/`Acceptor` 符号（满足 F2），仅通过叶子特征 `QuicDatagramIo` 消费上层经 `meow_common` 受保护 Socket 隘口创建好（或包装了 `dialer-proxy` 前置跳）的数据报通道（同时满足 F5 与前置跳代理链兼容）。
   - 统一封装 `build_quiche_tls()`、连接迁移、0-RTT 票据缓存（保留 TUIC `early_data_reason() == 2` 回退 1-RTT 契约与 MASQUE `custom_dcid_len`）、ACK 聚合及写通道零拷贝 `Bytes`，削减 **`~9,900` 行生产源码**并将 QUIC 单流吞吐推升 **`1.8x–2.5x`**。
2. **全协议栈覆盖 `IoStream` / `PacketIo` 与 Shadowsocks 全矩阵零退化自研收敛**：
   - 提取共享 `AeadFrameCodec`（基于 `meow_transport::crypto::AeadKey` 就地加解密单块复用 `BytesMut`），统一驱动 `Shadowsocks`、`VMess`、`Snell`（泛型 `SnellFraming<const VER: u8>`）与 `VLESS-Encryption`。
   - **Shadowsocks 仓内统一引擎的 6 项强制兼容与安全防线（替代外部 `shadowsocks` Crate 时的零回归门禁）**：
     1. **全密码矩阵兼容**：完整支持 AEAD-v1（`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`）、**AEAD-2022 全规格**（`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, 基于 BoringSSL 24B nonce 的 `2022-blake3-chacha20-poly1305`，以及多用户 **EIH `iPSK` `AES-ECB` 身份子密钥头** `shadowsocks_adapter.rs:206`）、传统流密码（`aes-*-cfb`, `aes-*-ctr`, `rc4-md5`, `chacha20-ietf` 直接走 BoringSSL `EVP_CIPHER`，`camellia-*-cfb` 仅挂在 `full` 可选特性下）与 `none`/`dummy`（显式禁用首包粘包合并 `:647`）。
     2. **200ms 服务端先发协议窗口（`SS_HEADER_WINDOW` `:627-818`）**：保留首帧地址延迟 200ms 等待首块载荷粘包或超时独立发出的状态机，保证 SMTP/SSH 等服务端先发 Banner 的协议经 SS 转发零死锁。
     3. **外部 SIP003 / SIP003u 子进程管理（`Sip003Process` `:321-345, 513-570`）**：内置 `~120` 行轻量级外部插件进程看门狗（处理 `obfs-local` 及本地 `allow-external-plugin: true` 场景下的临时回环端口分配、`SS_REMOTE_HOST`/`SS_LOCAL_PORT`/`SS_PLUGIN_OPTIONS` 环境变量与 `mode=tcp_and_udp|udp_only|tcp_only` 生命周期）。
     4. **认证后延迟登记的双层布隆盐值防重放（守护 `#442`）**：内置轻量级 Ping-Pong 双层布隆过滤器（默认 `ReplayAttackPolicy::Reject`），**严格仅在首个载荷记录通过 AEAD 认证后才登记对端盐值**（`shadowsocks_fast.rs:285-296, 868-905`，防止未认证垃圾包投毒填满布隆过滤器造成合法连接 DoS）；空 `flush`/`shutdown` 绝不发送裸盐（`naked_salt_not_emitted`）；单次 `poll_read` 解密上限 `DECRYPT_BUDGET_PER_POLL = 64` 防空记录洪泛饿死工作线程。
     5. **SIP022 TCP 时间戳（`±30s`）与出站 UDP `ServerReplyTracker` 防重放（`:766-852, 1693`）**：强制非零随机 `client_session_id`，维护 `MAX_TRACKED_SERVER_SESSIONS = 4` **LRU 淘汰（严禁 `clear()` 清空全部窗口）**，且**先通过 `ReplayWindow` 校验再插入/更新 LRU**（防止伪造重放包挤出活跃服务端会话窗口）；发包 `packet_id` 使用 `checked_increment` 在 `Uint::MAX - 1` 封顶重轮换会话，绝不在 32 位目标上回绕至 0。
     6. **密钥错误脱敏（`sanitize_server_config_error` `:604`）**：PSK / iPSK Base64 解码报错一律剥离原始字符与偏移，绝不向日志或 `-t` 输出泄露密钥片段。
   - 提取统一 `DatagramMux` 底座，使 `XUDP`、`Mux.Cool`、`smux`、`yamux`、`UoT` 原生实现零分配 `PacketIo`；提取 `DialPipeline` 统一 Happy Eyeballs、`OutboundBinding` 与 `dialer-proxy`。
3. **无锁代际快照代理组（`GroupBase` + `meow_common::AtomicSnap<GroupSnapshot>`）**：健康检查与 API 切换在后台原子发布新 `Arc<GroupSnapshot>`，连接转发路径零锁读取。

### 3.8 入站监听器、RFC 9112 防走私 HTTP 代理与隔离式字节码脚本引擎（`meow-listener`, `meow-http`, `meow-quickjs`）

#### 现状病灶（精确源码定位）
1. **七套重复入站 UDP 解复用器（`~7,500` 生产行）**：每条活跃 UDP 流独立分配 **`64 KiB` `Vec<u8>`**（`wireguard/inner_udp.rs:190`、`tailscale.rs:1542`、`shadowsocks.rs:1338`、`anytls_uot.rs:432`），千流空耗 `64 MiB` RSS。
2. **WG 与 Tailscale 入站 Actor 克隆（`4,214` 生产行）且阻塞全双工拆分**：`wireguard/actor.rs:1999` 与 `shadowsocks.rs:480` 仍调用借用式 `route_inbound_tcp(&mut stream)`；`stream_sniff.rs:53` 每次嗅探分配堆 `vec![0u8; 256]`。
3. **`http_proxy.rs`（`2,148` 生产行）`CONNECT` 快路径堆分配**与 **`QuickJS` 每请求从源码重编译 `globals.js` + 用户脚本**（`meow-http/src/script/quickjs.rs:45-56`）。

#### 目标设计规格
1. **七合一批量入站 UDP 解复用引擎（`InboundUdpDemux<E: UdpEgress>`）与 SS 入站安全契约**：
   - 统一封装 `establish_routed_udp()`、分片 `Slab` 流表、100ms 粗粒度空闲回收、端口 53 本地 DNS 劫持快路径及双级内存配额（每流 `FLOW_QUEUE_BYTES = 512 KiB` + 监听器全局 `<= 16 MiB` `MeterCharge`）。
   - **零每流 `64 KiB` 常驻缓冲 + 批量收发**：共享受 `MemoryReclaimer` 纳管的工作线程接收页池；Linux `tproxy/udp`（保留 `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR` cmsg 作为 `(client, orig_dst)` 流键与透明回包源 IP）、`shadowsocks` UDP 与 `socks5_udp` 启用 `recvmmsg`/`sendmmsg`（批大小 `32`）。
   - **入站协议特化安全钩子 `UdpEgress`**：完整保留 Shadowsocks 入站 SIP022 §3.2.4 安全契约（`shadowsocks.rs:455-745`）：拒绝 `packet_id == u64::MAX` 哨兵包而不占槽、会话重放窗口独立于流存活期保持 `SESSION_MIN_RETAIN = 60s`、**严格在重放窗口校验通过后才更新客户端漫游地址 `latest_peer`**（杜绝伪造源 IP 重放包劫持回包流向）、以及建流前校验 `meow_common::is_valid_host` 拦截权限混淆畸形域名（`a@evil.example`）。
2. **统一 `InboundTcpAcceptor`（含抗主动探测吸干）与 `NetstackInboundActor`**：
   - 合并 WireGuard、Tailscale 与 TUN 用户态栈的 AnyIP TCP 终结逻辑至 `meow-wgstack::NetstackInboundActor`，并将 `wireguard` 与 `shadowsocks` 入站全面升级至拥有所有权的 `route_inbound_tcp_conn`（**10/10 入站全双工拆分全覆盖**）；`stream_sniff.rs` 改为栈上 `[0u8; 256]`。
   - **保留抗主动探测字节边界防护（`shadowsocks.rs:34, 381-409`）**：SS 入站 TCP 握手 AEAD 解密失败（非 `UnexpectedEof`）时立即释放主 `max_connections` 信号量许可，并在独立的 `MAX_FAILED_HANDSHAKE_DRAINS = 64` 预算内持续吸干丢弃对端字节直至 EOF 或握手超时（`drain_failed_handshake`），防止 1 字节探测耗尽连接池或通过即时 `FIN`/`RST` 暴露代理指纹。
3. **`http_proxy.rs` 快慢分离重构：零分配栈上 `CONNECT` 快路径 + 100% 保留 RFC 9112 防走私明文状态机（`2,148 -> 1,250` 行）**：
   - **严禁移除明文 HTTP 防走私状态机**：若将普通明文 HTTP 代理简化为裸流透传，攻击者可利用 `Transfer-Encoding` 与 `Content-Length` 歧义、裸 `\n` 行尾或 HTTP 流水线（Pipelining）在首个请求体后夹带走私第二个跨目标请求，绕过 `meow-tunnel` 逐请求规则路由与 ACL 审计并投毒上游连接（RFC 9112 Request/Response Smuggling）。
   - **快通道（占 99% 流量的 HTTPS `CONNECT`）**：在 `[u8; 8192]` 栈缓冲上完成首包读取与零堆分配请求头扫描（**仍严格强制 CRLF 行尾、拒绝裸 `\r`/`\n`、拒绝多 `Host` 头或权威不一致 `#869`、校验 `is_valid_host` 与常量时间 `Proxy-Authorization`**），鉴权通过后直接回写 `200 Connection Established` 并移交 `route_inbound_tcp_conn`（`CONNECT` 建连 **0 次 `Vec`/`String` 堆分配**）。
   - **安全慢通道（明文 HTTP 转发与 `http-capture` MITM）**：**100% 保留 `SingleRequestClient`、`RequestBodyDecoder` 与 `ShutdownGate`（`http_proxy.rs:360-1055`）**：拒绝非绝对 URI 目标（防 `#1282` 自拨号死循环）、拒绝 `TE` 与 `CL` 并存、规范化校验重复 `Content-Length`、剥离 `Proxy-*` 及 `Connection` 头动态提名的所有逐跳头部、按精确解码的请求体边界向单请求出站流转发并门控半关闭排空（防止过早发送 TLS `close_notify` 截断源站响应），彻底阻断流水线请求走私。
4. **QuickJS 预编译不可变字节码 + 每次调用独立 `JSRuntime` 物理沙箱隔离（消除跨请求状态污染）**：
   - **沙箱隔离修正**：鉴于 `QuickJS-NG` 的 `JSRuntime` 持有全局 Promise `job_list`、Atom 表与内存计数器（跨不可信请求复用 `JSRuntime` 存在挂起微任务残留、内存配额提前耗尽与中断指针生命周期风险），**严禁跨请求共享可变 `JSRuntime`**！
   - **安全提速机制**：在配置/模块加载期通过 `JS_Eval(..., JS_EVAL_FLAG_COMPILE_ONLY)` + `JS_WriteObject` 将 `globals.js` 与用户脚本一次性预编译为**只读不可变字节码 `Arc<[u8]>`**；每次脚本钩子触发时创建全新的轻量 `JSRuntime` + `JSContext`（严格绑定独立的 `128 MiB` 内存上限、`512 KiB` 栈上限与 `Deadline` 中断锁存 `bridge.c:7`），直接通过 `JS_ReadObject(..., JS_READ_OBJ_BYTECODE)` 零解析加载执行，既消除 `~85%` 的 JS 词法/语法编译 CPU 开销，又 **100% 保持每次调用完全物理隔离的零残留安全边界**，且继续保持 `meow_quickjs::Error` 不透明错误语义（绝不将客体脚本异常文本打入日志泄露请求隐私，`lib.rs:28`）。`meow-http/src/ca.rs` 叶证书缓存扩容至 `512` 条并加入按域名 `SingleFlight` 合并并发冷握手签发。

### 3.9 零分配游标配置引擎（含防 RCE/防降级守卫）、取消安全差分 `EngineRuntime`、分层编译与锁步发布（`meow-config`, `meow-api`, `meow-app`, `Cargo.toml`, `meow-testkit`）

#### 现状病灶（精确源码定位）
1. **双阶段字典物化 vs `#[serde(flatten)]` 单态化炸弹**：
   - `proxy_parser.rs`（`4,816` 行）与 `provider_payload.rs` 先将每个节点物化为 `HashMap<String, serde_json::Value>` 再手工提取，10k 节点产生 `~200k` 次堆分配。
   - 而若改用 `#[derive(Deserialize)]` + `#[serde(flatten)]`（PR `#827` 教训），既会在运行期分配 `Content` 缓冲，又会单态化撑爆 `aarch64-musl minimal` 仅余 `54.8 KiB` 的 `8.5 MiB` 红线。
2. **启动/重载双轨重复与 `/connections` 重复序列化**。
3. **全局 `opt-level = "z"` 惩罚与 `minimal` 体积紧约束**（当前 `8,856,768 B`，上限 `8,912,896 B`）。

#### 目标设计规格
1. **基于 `yaml_tree::SpannedNode` 的零分配借用游标配置引擎（`YamlMapCursor` + `ParseSource` 安全上下文，`meow-config` 生产源码 `29,220 -> 11,800` 行）**：
   - **完整保留 `yaml_tree.rs` 核心安全与语法契约**：保留单一 `serde-saphyr` 入口构建借用式 `SpannedNode<'de>` 树（守护 `password: 000000` 原始字符串文本 `string_text`、锚点别名与 `<<` 合并键展开、**拒绝重复 YAML 键**、拒绝未知 `!tag`、精确 `line:col` 定位与 `indexmap` 文档顺序 `nameserver-policy`/`hosts` 语义）。
   - **零 `HashMap`、零 `#[serde(flatten)]` 的脏订阅兼容标量读取器**：`~250` 行非泛型单态 `YamlMapCursor<'de, 'tree>` 内置与现网 100% 对齐的真实订阅弱类型宽容度：
     - 引号十进制端口 `port: "443"`（**严格拒绝前导零 `"0443"` 八进制歧义** `proxy_parser.rs:36-56`）；
     - 未加引号数字转十进制文本（`reality-opts.short-id: 1234` `:1463-1479`）、`smux.brutal-opts` 弱类型（`enabled: 1`, `up: 100` `:953-1002`）、`alterId: "0"` 字符串/整数兼容；
     - `WireGuard`/`wireguard` 大小写别名、`smux`/`mux` 双别名、`sni`/`servername` 按协议优先级，以及 XHTTP 4 种范围语法（`100` / `"100-200"` / `[100,200]` / `{from,to}`）与驼峰/短横线别名（保留 `reject_conflicting_xhttp_aliases` 冲突硬拒绝）。
   - **四道不可绕过的输入安全与防降级红线（以 `ParseSource::{LocalConfig, RemoteUntrusted}` 类型强制）**：
     1. **防远程订阅命令注入 RCE（`#513`，`proxy_parser.rs:285-305`）**：`allow-external-plugin` 默认必须为 `false`，且当 `source == ParseSource::RemoteUntrusted`（`proxy-providers` / `subscriptions`）时**无条件硬拒绝任何外部插件子进程配置**；保留内置插件名（`COMPILED_OUT_PROTOCOLS` / `FEATURE_GATED_PLUGINS`）在未编译对应 feature 时必须报错或转死占位，**绝不回退执行系统 `PATH` 二进制**。
     2. **插件证书路径沙箱限制（`confine_plugin_cert_path` `:1344-1425`）**：`certificate` / `private-key` 等文件路径必须经 `resolve_home_contained` 校验严格受限于 `SAFE_PATHS` / home 目录内，阻断 `../` 穿越与任意文件探测。
     3. **Class-A 安全选项严格 Fail-Closed（严禁静默忽略降级明文）**：对 `ech-opts.enable: true` 但未开 `tls: true`（或配置在 `anytls` 上）、未实现或非法的证书固定/mTLS 字段（`fingerprint`, `cert-fingerprint`, `ca`, `ca-str`, `mldsa65-verify` 非法长度）、VMess `cipher: zero`、VLESS 废弃 `xtls-rprx-direct`/`splice`，一律硬拒绝；非 `strict` 订阅模式下解析失败的节点必须绑定 **`Unavailable` 死占位适配器（`placeholder_adapter_type` `:247-295`）**，**绝不允许回退为 `DIRECT` 直连泄漏流量**！
     4. **凭据零回显脱敏（`json_shape` `:24, 1138`）**：所有字段类型错误仅输出预期与实际类型形状（如 `expected string, got integer`），绝不在报错文本或日志中回显密码、UUID、私钥或 `ws-opts.path` 令牌。
2. **取消安全、差分套接字继承与三阶段防漏序的 `EngineRuntime::apply()` + 控制面安全守卫**：
   - **单一协调器收敛双轨生命周期**：`meow-app` 冷启动与 `PUT|PATCH /configs` / 订阅刷新共用 `CONFIG_MUTATION` 串行通道与 `SHUTDOWN_FENCE` 关停栅栏（`routes.rs:395-415`）。
   - **五项重载安全与平台兼容栅栏（100% 承接现网 `routes.rs` 不变量）**：
     1. **客户端断连取消免疫（`run_owned_mutation` `#974`）**：候选代际校验通过进入提交段后，在独立拥有的后台任务中连续持锁执行到底，HTTP 客户端中途断开绝不会造成半提交撕裂状态。
     2. **不可绕过的路由与防火墙锁定门禁**：即使携带 `?force=true`，也严格拦截被受管 `tproxy` 防火墙锁定的 `routing-mark` 运行期变更（`routing_mark_change_refused` `:1765`，防止出站包失去豁免自环）、拦截 `named_tun_enable_blocked` / `named_tun_fake_ip_guard` 冲突、拦截 `listener_route_deps_guard` 悬空引用及 `global-ua` CR/LF/NUL 头部注入（`#974`）。
     3. **Windows `dns.listen :53` -> TUN `local_dns::bind` 先释放后绑定交接（`dns_retire_conflicts_with_tun_bind` `:344-386`）**：同次提交中若独立 DNS 释放 `:53` 且 Windows TUN 需绑定回环 `:53`，先退役旧 DNS 任务并等待 `socket_weak` 归零后再拉起 TUN，根除 `EADDRINUSE` 误回滚；未变更端口的监听器与 `BoundDnsServer` 原位继承已绑定 Socket。
     4. **`dns.respect-rules` 三阶段严格防漏发布序（`#533` `:1975-2065`）**：严格按 **① `install_resolver_everywhere`（先接管 FakeIP 持久化所有权再冻结旧池，防止旧异步落盘覆盖新快照） -> ② 同步原子切换 `RouteTable` -> ③ `publish_respect_rules`** 顺序执行；在步骤 ③ 完成前 `respect_rules_cell` 保持为空（Fail-Closed），杜绝新 DNS 上游穿过旧规则表泄漏。
   - **API 广播与控制面安全中间件 100% 保留**：
     - `/connections` WS 按校验后的 `interval_ms`（保留 `0`/非法值 `400 Body invalid` 拒绝与 `[100ms, MAX]` 钳制，`routes.rs:905-925`）分桶惰性单采样广播；`/traffic`、`/memory`、`/logs` 单份 NDJSON `Arc<str>` 零重复分配扇出。
     - 完整保留 `subtle::ConstantTimeEq` 常量时间 Bearer 校验、`?token=` 严格限缩于 4 个 WS 升级端点（支持 HTTP/2 RFC 8441 Extended `CONNECT`，非升级 `CONNECT` 返回 `405`）、无 `secret` 模式下拒绝非回环 IP（`401`）+ 拒绝跨站 `Sec-Fetch-Site` 与非 `localhost`/IP 字面量的任意域名 `Host` 头（`403` **防浏览器 DNS Rebinding 攻击**）+ 无 `secret` 零 CORS 挂载，以及 `assume_json_body` / `allow_header_compat` 面板兼容层。
3. **不拆新包的精细分级 `opt-level = 3` 与 `crates.io` 发布元数据锁步（`ADR-0007` & `crate_publish_metadata_test`）**：
   - **保持 18 个生产 Crate 拓扑稳定（不拆分额外生产微包）**：
     - 第 1 步通过移除重复纯 Rust 密码学与外部 `shadowsocks` Crate、删除 `rule_ir.rs`、折叠 `relay.rs`/`proxy_parser.rs`/双轨重载，在 `aarch64-musl minimal` 上先行释放 **`>= 750 KiB – 1.5 MiB`** 二进制空间。
     - 第 2 步对 **Tier 1**（`meow-trie`、`meow-rules`，以及不进入 `minimal` 的 `meow-wgstack`、`meow-wireguard`）与 **Tier 2**（`meow-tunnel`、`meow-dns`）开启 `opt-level = 3`（冷管理路径标注 `#[cold] #[inline(never)]`）；对 `meow-transport` 与 `meow-proxy` 在确认 `aarch64-musl minimal <= 8,650,752 B`（保持 `>= 256 KiB` 余量）前提下开启 `opt-level = 3`（若局部超预算，仅对冷握手/配置转换模块施加 `#[cold]` 或保持包级 `opt-level = 2/"z"`，无需拆出新发布包，避免破坏 `crates.io` 拓扑）。
   - **`crate_publish_metadata_test`、Cargo RFC 2906 纯路径 `dev-dependencies` 与发版脚本锁步更新**：
     - 在 M3.1 新增 `crates/meow-testkit`（`publish = false`，版本号与 workspace 锁步）及退役 `meow-anytls`、M3.5 退役 `meow-lwip` 时，同步更新 `crates/meow-common/tests/crate_publish_metadata_test.rs` 中的 `PUBLISHABLE` / `UNPUBLISHED` 常量表及 `scripts/release/prepare.sh` 拓扑列表。
     - **Cargo RFC 2906 铁律**：所有可发布 Crate 引用未发布的 `meow-testkit` 时，在 `[dev-dependencies]` 中**必须仅写 `path = "../meow-testkit"` 且严禁携带 `version` 字段**（否则 `cargo publish` 会向 `crates.io` 解析不存在的包而失败，`crate_publish_metadata_test` 予以强制校验）。
4. **最小按需 `meow-testkit`（零豁免 F5 门禁）与跨平台技能资产去重（测试 `345,251 -> 136,100` 行，`-60.6%`）**：
   - `crates/meow-testkit` 严守**按需渐进、零死代码、零整包豁免**三原则：仅当同 PR 存在真实测试调用方时才迁入共享桩（M3.1 PR #1329 仅落地 `316` 行被 `anytls_integration` 与 `anytls_leak` 实际消费的 `LoopbackAnytlsServer` 与 `tls` 证书夹具），且完整纳入 `crate_invariants_test::outbound_sockets_use_meow_common_chokepoints`（F5）精确计数扫描。
   - `.claude/skills` 与 `.github/skills` 公共 `.mjs`/`.js` 实现在独立 PR #1330 中提取至 `scripts/agent-skills/i-impeccable/` + `60` 个 1 行 ES Module 薄包装器（兼容 Windows `core.symlinks = false` 及直接库导入回退解析），实测净减 `32,887` 行。

## 4. 兼容性与安全不变量全量守护矩阵（Zero-Regression & Security Gates）

任何阶段的重构 PR 必须逐项通过以下兼容性与安全门禁核验，严禁通过删减断言或放宽校验来换取代码行数下降：

| 守护维度 | 不可违背的兼容性与安全契约 | 自动化验证门禁 |
| :--- | :--- | :--- |
| **出站 Socket 唯一保护隘口 (`F5` `#695`)** | 全仓所有出站 TCP/UDP（含 GSO/GRO `BatchUdpSocket`、`QuicCore` 及 `meow-testkit`）100% 经由 `meow_common::socket_protect` 创建或精确计数白名单审计，确保 Android `VpnService.protect(fd)`、`SO_MARK`、`OutboundBinding` 零绕过 | `crate_invariants_test`（F5 零整包豁免）、`direct_udp_binding`、`socket_factory_snapshot` |
| **叶子层隔离与发布锁步 (`ADR-0001`/`0007`)** | `meow-transport/src/` 零 `meow-*` 依赖且零 `bind`/`listen`/`accept`/`Server`/`Acceptor` 符号（F2）；`minimal <= 8,912,896 B` 且零 `quiche`/`smoltcp`/`rusqlite`；`PUBLISHABLE`/`UNPUBLISHED`、RFC 2906 纯 `path` `dev-dependencies` 与 `prepare.sh` 锁步 | `crate_invariants_test`（F1–F5）、`crate_publish_metadata_test`、CI `size` 任务、`minimal` `cargo tree` 断言 |
| **防 HTTP 走私与头部安全 (`RFC 9112`)** | `http_proxy.rs` 栈上 `CONNECT` 快路径与明文 `SingleRequestClient` + `ShutdownGate` 均强制拒绝裸 `\r`/`\n`、拒绝 `TE`+`CL` 共存、规范化重复 `CL`、剥离 `Connection` 提名逐跳头、拒绝多 `Host`（`#869`）与非绝对目标（`#1282`） | `host_validation`、`http_connection_close`、新增流水线走私与 `TE`+`CL` 对抗单测 |
| **DNS 逐 Owner 防漏与 0x20 (`ADR-0013`)** | 0x20 原始 QNAME 大小写回显；双栈 `merge_family` 与 `600s` 嗅探反查；`HTTPS`/`SVCB` 缓存命中时**逐条 RR 按 `rr.owner`（`xn--` 原始线标签）动态求值 `fake_ip_active_for`** 剥离 IP hints 并清理 `mandatory`（堵死 CNAME/附加区源站 IP 泄露）；`nftset` 先注入后回包 | `dns_cache_test`、`dns_response_rules`、`linux_dns_reply`、新增 CNAME->FakeIP `HTTPS` 缓存防漏单测 |
| **SS 全矩阵、防重放与抗主动探测** | 完整支持 AEAD-v1、AEAD-2022（含 XChaCha20 与 EIH 多用户头）、流密码、`none` 禁粘包、`200ms` 服务端先发窗口与外部 `Sip003Process`；**首记录认证后延迟登记布隆盐值防重放（`#442`）**、零裸盐、`64` 空记录轮询上限；入站失败释放主配额并在 `64` 独立配额下吸干防探测；SIP022 UDP 4 会话 LRU + `60s` 窗口驻留 + **重放校验通过后才更新漫游 `latest_peer`** + `checked_increment` 防回绕 | `ss_listener_integration`、`shadowsocks_integration`、`v2ray_plugin_integration`、`gost_plugin_integration`、`kcptun_e2e`（全 14 种 `crypt` 往返） |
| **配置防 RCE、路径限制与防静默降级** | `YamlMapCursor` 兼容引号端口（禁前导零八进制）、未引号 `short-id`、XHTTP 4 形态范围；远程订阅无条件禁外部插件 RCE（`#513`）；`SAFE_PATHS` 限制插件证书路径；Class-A 安全项（ECH 无 TLS、未实现 pin/mTLS、`cipher: zero`）严格 Fail-Closed，坏节点转 `Unavailable` 死占位绝不落 `DIRECT`；报错 `json_shape` 零密钥回显 | `config_test`、`yaml_backend_test`、`yaml_boundary_test`、`vless_config_test`、`subscription_refresh_test`、`ss`-only 保留插件名单测 |
| **QuickJS 沙箱物理隔离与隐私保护** | 配置期预编译只读字节码 `Arc<[u8]>`，**每次钩子调用新建独立 `JSRuntime` + `JSContext`**（独立 `128 MiB` 内存上限、`512 KiB` 栈与锁存 `Deadline` 中断），零跨请求 Promise/Atom 残留，异常不透明化防日志泄密 | `cargo test -p meow-quickjs`、`node tests/test_surge_scripts.mjs`、跨调用微任务/内存上限隔离单测 |
| **REST/WS 面板兼容与热重载防漏序** | `conn_seq: u64` 派生 RFC 4122 UUIDv4 零碰撞；`ProxyIdRegistry` 跨重载保留已删代理历史流量；`/connections?interval=` 分桶广播与 `0` 值 `400` 兼容；`run_owned_mutation` 取消原子性；Windows `:53` DNS->TUN 预释放交接；`install_resolver -> RouteTable -> publish_respect_rules` 三步防漏栅栏；常量时间 Bearer 与无密钥防 DNS Rebinding 守卫 | `api_test`、`api_endpoint_test`、`api_logs_ws_test`、`statistics_test`、`mihomo_compat`、`meow_cli_test` |
| **TUN / 透明代理兼容与防驻留 (`ADR-0008`)** | Linux TUN `system` 栈独立处理 ICMP Echo 与分片重组；虚拟网卡校验和卸载适配；批内 `SYN` 即时补槽零虚假 `RST`；**出站拨号失败发 `TCP RST`（守护 Happy Eyeballs 快速回退） vs 正常 EOF 发 `FIN`**；超 MTU `DF=1` 回 ICMP PTB；`tls_slab_pool` 接入 `MemoryReclaimer::on_worker` | `alloc_count_test`、`memory_reclaim`、`test_tproxy_docker.sh`、TUN Happy Eyeballs 双栈快速回退与百流突发 `SYN` 单测 |
| **32 位原子与结构体预算 (`ADR-0011`)** | 跨平台路径统一使用 `meow_common::atomic` / `AtomicUsize` + `wrapping_sub`（兼容 MIPS32）；`Metadata <= 224 B`、`ConnSlotHot <= 64 B`、`UdpSession <= 40 B`、`CacheEntry <= 40 B` | MIPS32 / 32 位交叉目标 `cargo check` + 每次提交附 `-Zprint-type-sizes` 前后字节表 |

## 5. 六阶段渐进式实施路线图与回退触发器

所有阶段均在独立特性分支推进，所有编译与测试固定使用外部构建盘（`CARGO_TARGET_DIR=/Volumes/CK_Data/rust-target`），每个 PR 通过三态 Clippy、`cargo doc`、结构体积表、兼容性/安全门禁与配对 A/B 基准后方可合入：

1. **阶段 M3.1 — 职责正交三 PR 拆分落地：跨平台技能去重（PR #1330）、安全 BoringSSL 统一与无套接字 AnyTLS 收敛（PR #1329）及规格书基线** *(已实施待合入)*
   - **PR #1330（`chore/dedup-agent-skill-scripts`）**：将 `.claude/skills` 与 `.github/skills` 公共实现提取至 `scripts/agent-skills/i-impeccable/` + 60 个 1 行 ESM 薄入口（含库导入模式 `SKILL.md` 回退解析，兼容 Windows `core.symlinks=false`，净减 `32,887` 行）。
   - **PR #1329（`refactor/m3-1-lean-foundation`）**：`meow-wireguard` 全面切至安全 `boring::aead::AeadCtx`（`0` 处 `unsafe`，移除 `boring-sys`/`chacha20poly1305`/`aead`）；`meow-transport` 落地安全优先的 `crypto.rs`（`AeadKey` 含 XChaCha20-Poly1305、安全 `boring::hash::hash` MD5/SHA-256、RFC 7748 低阶点拒绝 X25519、PBKDF2-HMAC-SHA1、零化 `AesEcb`/`TdesEde3`；流密码留待 M3.4 同调用方一并迁入）、`tls_record.rs`（`85` 行）及纯流层无套接字 `meow_transport::anytls`（`4,266` 生产行 + `1,242` 单测行，`33` 项单测）；按需最小化落地 `crates/meow-testkit`（`316` 行，纳入 F5 精确扫描与 Cargo RFC 2906 纯 `path` 约束）；保留 `kcptun` 门控分组密码以维持 14 种 KCP `crypt` 100% 兼容，整包退役 `crates/meow-anytls`（本 PR 净减 `22,446` 行），并锁步更新 `crate_publish_metadata_test.rs` 与 `scripts/release/prepare.sh`。
   - **量化门槛**：`crate_invariants_test`（F1–F5 含 `meow-testkit` 扫描）与 `crate_publish_metadata_test` 全绿；`anytls` `33` 项单测 + `anytls_integration` + `anytls_leak` 全绿；`kcptun_e2e` 与 `wireguard` 全绿；CI `size`（`aarch64-musl minimal`）、`openwrt` 与 `windows` 全绿。
2. **阶段 M3.2 — 受保护 Socket 批量隘口、对象安全 `IoStream`/`PacketIo`、隧道单一转发器与 64 位无碰撞 `Slab`**
   - 在 `meow-common` 落地 `IoStream`、重试幂等 `PacketIo`、GSO/GRO 受保护 Socket 工厂、`AtomicSnap` 与 `sqlite_ring.rs`；折叠 `meow-tunnel/src/relay.rs`（`tls_slab_pool` 接入 `MemoryReclaimer::on_worker`）、`udp.rs`（100ms `AtomicU` 时钟 + 批量 NAT）与 `statistics.rs`（`<= 64 B` `ConnSlotHot` + `conn_seq: u64` 零碰撞 RFC4122 UUIDv4 + 跨重载永久驻留 `ProxyIdRegistry`）。
   - 开启 Tier 1（`meow-trie`, `meow-rules`, `meow-wgstack`, `meow-wireguard`）与 Tier 2（`meow-tunnel`, `meow-dns`）`opt-level = 3`。
   - **量化门槛**：`W3` 建连速率 `>= 2.0x`；`ADR-0008` `alloc_count_test`、`memory_reclaim`、`traffic_ledger`、`statistics_test` 与 `crate_invariants_test` F5 全绿。
3. **阶段 M3.3 — 4 遍优化 `16 B` `RuleInstr` 字节码引擎与逐 Owner 防漏 SIEVE DNS 引擎**
   - 将 `rule_ir.rs` 4 遍优化器迁入 `meow-rules`，一步编译为 `16 B` `RuleInstr` + `HostPreIndex`（`DomainTrie` + `meow-trie::KeywordTrie` 联合 `0..scan_end` 裁剪，完整兼容 REST 规则动态禁用位、`SwappableSet` 热刷新与 `TargetCheck`），彻底删除 `meow-tunnel/src/rule_ir.rs`（`-5,961` 行）。
   - `meow-dns` 切换至 `RwLock<ClockCache>`（`40 B` `CacheEntry`）、`[u8; 1232]` 栈上零分配 0x20 原样回显合成与**逐条 RR Owner 动态判定 `fake_ip_active_for` 的 `512` 槽 `HTTPS`/`SVCB` 防漏缓存**。
   - **量化门槛**：`W5` 规则匹配吞吐 `>= 2.5x`，`footprint_test` 内存不退化；`W4` DNS QPS `>= 2.8x`；CNAME->FakeIP `HTTPS` 防漏单测全绿。
4. **阶段 M3.4 — 特性门控五合一 `QuicClientPool`、全契约零拷贝 `ws.rs`、全矩阵防重放 SS 收敛与全出站快速路径**
   - 在 `meow-transport` 落地零拷贝 `ws.rs`（`~850` 行，移除 `tokio-tungstenite`，100% 保留延迟 Early-Data、`UpgradeShared` 双半部唤醒、`FanoutWake` 读驱写排空、写错误延迟浮出与原始 `errno`）与 `#[cfg(feature = "quic")]` 门控的 `QuicCore`；合并 `meow-proxy` 4 套 QUIC 驱动与 `meow-dns/src/quic.rs`。
   - 落地 `AeadFrameCodec` 与仓内完整版 `meow-proxy::ss`（覆盖 AEAD-v1、AEAD-2022 含 XChaCha20/EIH、流密码、`none`、`200ms` 服务端先发窗口、`Sip003Process`、认证后延迟布隆盐值防重放 `#442`、SIP022 4 会话 LRU 防重放与密钥错误脱敏），移除外部 `shadowsocks` Crate 重复 RustCrypto 依赖；落地 `SnellFraming<VER>`、`DatagramMux`、`DialPipeline` 与无锁代理组，在 `aarch64-musl minimal` 保持 `>= 256 KiB` 余量下开启热路径 `opt-level = 3`。
   - **量化门槛**：QUIC / H3 / WS / SS 单流吞吐 `>= 2.0x`；`minimal` 零 `quiche` 与零 RustCrypto AEAD 副本断言通过；`ws_test` 与全套 SS/插件集成测试全绿。
5. **阶段 M3.5 — 用户态网络栈无死角统一（退役 `meow-lwip`）、七合一入站 UDP、防走私 `http_proxy` 与隔离字节码 `QuickJS`**
   - 完成 `tun/system.rs` 内置 ICMP Echo + `meow-wgstack` 分片旁路重组、虚拟网卡 `ChecksumCapabilities`、批内 `SYN` 即时补槽、**出站拨号失败 `socket.abort() -> TCP RST`（守护 Happy Eyeballs）** 与超 MTU ICMP PTB，将 `listener-tun` 迁移至 `meow-wgstack` 并合并 WG/Tailscale 入站 Actor，正式删除 `crates/meow-lwip`（`-63,479` 行 C/H，同步更新 `crate_publish_metadata_test.rs` 与 `prepare.sh`）。
   - 落地 `InboundUdpDemux`（含 SS 入站 SIP022 `60s` 窗口与重放后漫游更新、`is_valid_host` 校验）、`InboundTcpAcceptor`（含 SS 入站 `64` 槽失败吸干抗探测）、快慢分离版 `http_proxy.rs`（栈上零分配 `CONNECT` + 完整 `SingleRequestClient` RFC 9112 防走私状态机）、**每次调用独立 `JSRuntime` 的 `meow-quickjs` 预编译字节码执行器**及 `ca.rs` 512 槽单飞缓存。
   - **回退/调整触发器**：退役 `meow-lwip` 前必须在 Windows Wintun、macOS `utun` 与 Linux（`system` + 用户态栈）三平台通过百流突发 `SYN`、Happy Eyeballs IPv6 失败毫秒级回退、IP 分片、PMTUD、ICMP `ping` 与 `FIN` 半关闭配对回归。
   - **量化门槛**：入站 UDP PPS `>= 2.2x`，千流并发 UDP 内存下降 `>= 75%`，`CONNECT` 建连零堆分配，脚本钩子编译开销下降 `>= 80%` 且跨请求零状态共享。
6. **阶段 M3.6 — 带 `ParseSource` 安全门禁的 `YamlMapCursor`、取消安全 `EngineRuntime` 与全量收官门禁**
   - 落地 `YamlMapCursor` + `define_proxy_spec!` 单遍强类型解析（兼容全量脏订阅标量写法，锁死远程订阅外部插件 RCE `#513`、`SAFE_PATHS` 证书限制、Class-A Fail-Closed 防降级、`Unavailable` 死占位与 `json_shape` 脱敏），收敛 `meow-config` 测试为 YAML 表驱动套件。
   - 落地 `EngineRuntime::apply()`（含 `run_owned_mutation` 取消原子性、Windows `:53` DNS->TUN 预释放交接、`install_resolver -> RouteTable -> publish_respect_rules` 三阶段防漏栅栏、`routing-mark` 防火墙锁定守卫），切换 `/connections` 为按 `interval_ms` 分桶惰性广播并压缩 `api_test.rs`。
   - **收官总验**：全仓 Rust 总行数 `<= 260,000` 行（较 `617,780` 行下降 `>= 57%`），`CLAUDE.md` 全量 Regression Bar 100% 绿灯，`ADR-0006` W1–W5 与各协议端到端配对 A/B 基准中位数全面达成 **`>= 2.0x`** 目标。
